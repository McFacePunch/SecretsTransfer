#!/bin/sh
# Prepares the Compose stack. Run it before the first "compose up", and again
# after every update of the checkout:
#
#   sh deploy/compose/init.sh
#
# It is safe to run again: files that exist are never overwritten. Where the
# modes of the three files below or of their directory are no longer what this
# script gave them (after a copy that was made without modes, or a restore),
# it sets them again and says so: the password may have been readable for
# other users of the host meanwhile.
#
# First it makes Caddyfile and valkey.conf readable for everyone. They hold no
# secrets, and Caddy and Valkey read them inside their containers as users
# that do not own the files of this checkout. Files checked out under a strict
# umask (027 or 077) would be closed to them, and both containers would
# restart in a loop.
#
# Then, the first time only, it generates one random password and stores it in
# three files in the git-ignored directory deploy/compose/secrets/:
#
#   secrets/app.env      SENSITIVE, mode 0600. ST_REDIS_URL with the password.
#                        Compose reads it and passes it to the app as
#                        environment. To change other settings of the app, add
#                        ST_* lines to this file (deploy/systemd/config.env.example
#                        lists them); ST_LISTEN and ST_TRUSTED_PROXIES are fixed
#                        in compose.yaml. The file is read by Compose, not by
#                        the app, and Compose has rules of its own: a # after
#                        a space starts a comment, quotes are removed and $ is
#                        expanded. Keep all three out of the values.
#   secrets/valkey.env   SENSITIVE, mode 0600. The same password for the
#                        health check that runs inside the Valkey container.
#   secrets/users.acl    The Valkey ACL file. It holds the SHA-256 hash of the
#                        password, not the password, and the hash of 256
#                        random bits cannot be reversed. Mode 0644 on purpose:
#                        it is bind-mounted into the Valkey container, where
#                        the server runs as its own user (uid 999) and on a
#                        Linux host can open only a file that others may read.
#
# The directory itself is 0700, so other users of the host reach none of the
# three. The two .env files are read by Compose as the user who runs it, never
# by a container, which is why they can stay 0600.
#
# To rotate the password, in deploy/compose:
#
#   1. docker compose down
#   2. save the lines you added to secrets/app.env, then remove secrets/
#   3. sh init.sh, then add your lines to the new secrets/app.env
#   4. docker compose up -d
#
# Save those lines outside the checkout, and keep no copy of the three files
# or of the directory inside it. The repository ignores secrets/ and the
# usual names of such copies (secrets.bak, app.env.saved), but no rule knows
# every name, and a copy that is committed carries the password.
#
# The containers must be created anew: one that was only stopped and started
# keeps the old password. Valkey restarts on the way, so the secrets that are
# still waiting are discarded.

set -eu
umask 077

fail() {
	echo "init.sh: $*" >&2
	exit 1
}

# keep_mode <mode in digits> <the same as ls prints it> <file>
# Gives the file that mode, unless it has it: in what ls prints, the nine
# characters after the first are the mode.
keep_mode() {
	case $(ls -dLl "$3") in
	?"$2"*) ;;
	*)
		chmod "$1" "$3" || fail "could not set the mode of $3."
		repaired=yes
		;;
	esac
}

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
dir=$here/secrets
app_env=$dir/app.env
valkey_env=$dir/valkey.env
acl=$dir/users.acl

for file in "$here/Caddyfile" "$here/valkey.conf"; do
	[ -f "$file" ] || fail "$file is missing."
	# In the mode that ls prints, the eighth character is "r" when others may
	# read the file. Only a file that needs it is changed.
	case $(ls -dLl "$file") in
	???????r*) ;;
	*) chmod a+r "$file" || fail "could not make $file readable for its container." ;;
	esac
done

# The three files come from one password, so they exist together or not at
# all. Each must be a file with content: a container runtime that is told to
# mount a missing file puts a directory in its place.
found=0
for file in "$app_env" "$valkey_env" "$acl"; do
	if [ -f "$file" ] && [ -s "$file" ]; then
		found=$((found + 1))
	elif [ -e "$file" ] || [ -L "$file" ]; then
		fail "$file is not a file with content. Remove the directory $dir (as root if Docker created a part of it) and run this script again."
	fi
done
if [ "$found" -eq 3 ]; then
	# What the files hold is never changed. Their modes are put back where
	# they are not what this script gave them: with the directory and a .env
	# file open, every user of the host can read the password. Only a file
	# that needs it is changed.
	repaired=no
	keep_mode 700 rwx------ "$dir"
	keep_mode 600 rw------- "$app_env"
	keep_mode 600 rw------- "$valkey_env"
	keep_mode 644 rw-r--r-- "$acl"
	echo "init.sh: the credentials in $dir exist and were not changed."
	if [ "$repaired" = yes ]; then
		echo "init.sh: their modes were not as this script sets them, and were set again. If other users of this host could read app.env or valkey.env meanwhile, rotate the password: the top of this script says how."
	fi
	exit 0
fi
if [ "$found" -ne 0 ]; then
	fail "$dir holds only some of app.env, valkey.env and users.acl. They belong together: remove the directory and run this script again."
fi

# The Valkey user the app logs in as, and everything it may do: touch its own
# keys, use no pub/sub channel, and send exactly the commands the app sends.
#   set                    store a secret (SET ... NX PX)
#   eval                   the one Lua script that hands a secret out
#   get pttl setrange del  called from inside that script, and Valkey checks
#                          them against this list too; del also destroys a secret
#   ping                   health monitor
#   info                   check of maxmemory and maxmemory-policy, at startup
#                          and while running; replicas; a restart of Valkey
#   config|get             warning about persistence settings, at startup and
#                          while running (read-only)
#
# This limits keys and commands, not memory. Whoever has this password and can
# reach Valkey can make it use more memory than its container may have (one
# SETRANGE far beyond the end of a value is enough). Valkey is then killed,
# and every secret that was still waiting is lost; none is revealed. No
# setting prevents this. What protects the stack is that only the app can
# reach Valkey (the "store" network) and that the password files are 0600.
user=st-app
rules='~st1:* resetchannels -@all +set +get +pttl +setrange +del +eval +ping +info +config|get'

# 256 bits from the kernel, as 64 hex digits: safe in a URL, an env file and
# the ACL file without quoting or encoding.
password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
case $password in
*[!0-9a-f]*) fail "could not read /dev/urandom." ;;
esac
[ "${#password}" -eq 64 ] || fail "could not read /dev/urandom."

if command -v sha256sum >/dev/null 2>&1; then
	hash=$(printf '%s' "$password" | sha256sum)
elif command -v shasum >/dev/null 2>&1; then
	hash=$(printf '%s' "$password" | shasum -a 256)
else
	fail "sha256sum or shasum is required."
fi
hash=${hash%% *}
case $hash in
*[!0-9a-f]*) fail "could not compute the SHA-256 hash." ;;
esac
[ "${#hash}" -eq 64 ] || fail "could not compute the SHA-256 hash."

mkdir -p "$dir"
chmod 700 "$dir"

# noclobber: a redirection onto a file that exists fails instead of replacing it.
set -C
printf 'ST_REDIS_URL=redis://%s:%s@valkey:6379\n' "$user" "$password" >"$app_env"
printf 'VALKEYCLI_AUTH=%s\n' "$password" >"$valkey_env"
printf 'user default off\nuser %s on #%s %s\n' "$user" "$hash" "$rules" >"$acl"
chmod 644 "$acl"

echo "init.sh: created app.env, valkey.env (both sensitive) and users.acl in $dir"
