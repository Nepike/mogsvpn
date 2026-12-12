#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && $# -ge 1 && $# -le 2 ]] || { echo 'Usage: sudo bash setup-agent.sh WORKSPACE_OWNER [PROJECT_ROOT]' >&2; exit 2; }
owner=$1
account_home=$(getent passwd "$owner" | cut -d: -f6)
root=${2:-$account_home/claude-work}
[[ $root != / && $root != "$account_home" ]]
[[ $(id -u "$owner") != 0 && $owner != claude && $(realpath -e -- "$root") == "$root" && -d $root ]]
for tool in setfacl tmux runuser; do command -v "$tool" >/dev/null; done
test -x /usr/local/bin/claude
if ! id claude >/dev/null 2>&1; then
    useradd --create-home --user-group --shell /bin/bash claude
fi
[[ $(getent passwd claude | cut -d: -f6) == /home/claude && $(id -Gn claude) == claude && $(id -u claude) != 0 ]]
chmod 700 /home/claude
runuser -u claude -- bash -c '
    mkdir -p -m 700 ~/.claude
    rule="Only the owner commits or pushes. Use Git for read-only operations only."
    grep -Fxq "$rule" ~/.claude/CLAUDE.md 2>/dev/null || printf "\n%s\n" "$rule" >> ~/.claude/CLAUDE.md
'
runuser -u "$owner" -- setfacl -m u:claude:--x "$account_home"
# Apply changes as each owner, never following project symlinks as root.
for user in "$owner" claude; do
    runuser -u "$user" -- find -P "$root" -xdev -type d -user "$user" -exec setfacl -m "u:$owner:rwx,u:claude:rwx,d:u:$owner:rwx,d:u:claude:rwx" -- '{}' +
    runuser -u "$user" -- find -P "$root" -xdev -type f -user "$user" -exec setfacl -m "u:$owner:rwX,u:claude:rwX" -- '{}' +
done
printf '%s\n' "$root" >/etc/claude-project-root
chmod 644 /etc/claude-project-root
install -m 755 "$(dirname "$0")/claude-project" /usr/local/bin/claude-project
probe=$(runuser -u "$owner" -- mktemp -d "$root/.acl-check.XXXXXXXX")
trap 'rmdir -- "$probe" 2>/dev/null || true' EXIT
# mktemp explicitly requests mode 0700. Normal project directories use 0777 before ACL processing.
runuser -u "$owner" -- chmod g+rwx "$probe"
runuser -u "$owner" -- touch "$probe/from-owner"
runuser -u claude -- sh -c 'echo agent >>"$1/from-owner"; rm "$1/from-owner"; touch "$1/from-agent"' sh "$probe"
runuser -u "$owner" -- sh -c 'echo owner >>"$1/from-agent"; rm "$1/from-agent"' sh "$probe"
runuser -u claude -- /usr/local/bin/claude --version
echo 'Workspace ACL probe passed.'
