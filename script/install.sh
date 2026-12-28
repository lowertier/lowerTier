#!/bin/bash
set -euo pipefail

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'EOF'
Usage: install.sh install|update|uninstall [absolute directory] [options]
       install.sh help

Default directory: /opt/lowertier. A parent directory gets a lowertier
subdirectory unless --skip-folder-fix is supplied.
  --join CODE           Join an existing network during initial installation
  --gh-proxy URL        Prefix the GitHub archive URL with an HTTP(S) proxy
  --no-gh-proxy         Download directly from GitHub (default)
  --skip-folder-fix     Use the exact directory
  --skip-folder-verify  Allow unrelated files in the installation directory
Update validates all configurations and restarts active services.
Uninstall keeps configuration, credentials and logs.
EOF
}

action=${1:-help}
case "$action" in
  help|-h|--help) usage; exit 0 ;;
  install|update|uninstall) shift ;;
  *) die "Unknown command. See install.sh help." ;;
esac
path=
proxy=
join=
exact=false
allow_files=false
while (( $# )); do
  case "$1" in
    --join)
      [[ $action == install && -z $join && -n ${2:-} && $2 != -* ]] || die "install accepts one --join CODE"
      join=$2; shift ;;
    --gh-proxy)
      case ${2:-} in http://?*|https://?*) proxy=${2%/}/ ;; *) die "--gh-proxy requires an HTTP(S) URL" ;; esac
      shift ;;
    --no-gh-proxy) proxy= ;;
    --skip-folder-fix) exact=true ;;
    --skip-folder-verify) allow_files=true ;;
    /*) [[ -z $path ]] || die "Specify one directory"; path=${1%/}; [[ -n $path ]] || die "Invalid directory" ;;
    *) die "Expected an absolute directory or a supported option. See install.sh help." ;;
  esac
  shift
done
path=${path:-/opt/lowertier}
if ! $exact && [[ $path != */lowertier ]]; then path=$path/lowertier; fi
# The path is embedded in TOML, XML, unit files and a shell script.
case "$path/" in *[!a-zA-Z0-9_./\ -]*|*//*|*/../*|*/./*) die "Unsafe installation directory" ;; esac
[[ $(id -u) == 0 ]] || die "Run as root"

label=com.lowertier.default
case $(uname -s) in
  Darwin)
    os=macos
    manager=launchd
    bin=/usr/local/bin
    service=/Library/LaunchDaemons/$label.plist ;;
  Linux)
    os=linux
    bin=/usr/sbin
    if command -v systemctl >/dev/null; then
      manager=systemd
      service=/etc/systemd/system/lowertier@.service
    elif command -v rc-update >/dev/null && command -v rc-service >/dev/null; then
      manager=openrc
      service=/etc/init.d/lowertier
    else
      die "Linux requires systemd or OpenRC"
    fi ;;
  *) die "Supported systems are Linux and macOS" ;;
esac

config=$path/config/default.toml
tools="lowertier lowertier-tracker"
if [[ $action == install ]]; then
  [[ ! -e $service && ! -L $service ]] || die "Service already installed. Use update."
  if ! $allow_files && [[ -d $path && -n $(ls -A "$path") ]]; then
    die "Installation requires an empty directory. Use update for an existing installation."
  fi
  [[ ! -e $config && ! -L $config ]] || die "Configuration already exists"
else
  [[ -x $path/lowertier && -f $service ]] && grep -Fq "$path/lowertier" "$service" ||
    die "No matching LowTier service at $path"
fi
for tool in $tools; do
  if [[ -L $bin/$tool ]]; then
    [[ $(readlink "$bin/$tool") == "$path/$tool" ]] || die "Unrelated link at $bin/$tool"
  elif [[ -e $bin/$tool ]]; then
    die "Unrelated file at $bin/$tool"
  fi
done

if [[ $action == uninstall ]]; then
  case "$manager" in
    launchd)
      if launchctl print "system/$label" >/dev/null 2>&1; then launchctl bootout "system/$label"; fi ;;
    systemd)
      systemctl stop 'lowertier@*.service'
      for file in "$path"/config/*.toml; do
        [[ -f $file ]] || continue
        name=${file##*/}
        systemctl disable "lowertier@${name%.toml}.service"
      done ;;
    openrc)
      if rc-service lowertier status >/dev/null 2>&1; then rc-service lowertier stop; fi
      rc-update del lowertier default ;;
  esac
  rm -f "$service"
  if [[ $manager == systemd ]]; then systemctl daemon-reload; fi
  for tool in $tools; do rm -f "$bin/$tool" "$path/$tool"; done
  echo "Removed LowTier. Configuration retained in $path/config."
  exit 0
fi

case $(uname -m) in
  x86_64|amd64) arch=x86_64 ;;
  arm64|aarch64) arch=aarch64 ;;
  *) die "Unsupported architecture" ;;
esac
for cmd in curl unzip; do command -v "$cmd" >/dev/null || die "Missing $cmd"; done
mkdir -p "$path" "$bin"
[[ -O $path && ! -L $path ]] || die "Use a root-owned installation directory, not a symlink"
[[ ! -L $path/config ]] || die "Configuration directory must not be a symlink"
stage=$(mktemp -d "$path/.install.XXXXXX")
trap 'rm -rf "$stage"' EXIT
repo=lowertier/lowerTier
version=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" |
  sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
[[ $version =~ ^v[0-9][a-zA-Z0-9._-]*$ ]] || die "Invalid GitHub release tag"
asset=lowertier-$os-$arch-$version.zip
echo "Downloading $asset"
curl -fsSL "${proxy}https://github.com/$repo/releases/download/$version/$asset" -o "$stage/release.zip"
for tool in $tools; do
  unzip -p "$stage/release.zip" "$tool" > "$stage/$tool"
  [[ -s $stage/$tool && ! -d $path/$tool ]] || die "Invalid binary or destination for $tool"
  chmod 755 "$stage/$tool"
done

if [[ $action == install ]]; then
  mkdir -p "$path/config"
  if [[ -n $join ]]; then
    "$stage/lowertier" init "$config" --join "$join"
  else
    "$stage/lowertier" init "$config" --network default
  fi
  printf '\n[control]\ntoken_file = "%s/config/control.token"\n' "$path" >> "$config"
fi
[[ -f $config ]] || die "Missing $config"
for file in "$path"/config/*.toml; do
  "$stage/lowertier" check -c "$file"
done

case "$manager" in
  launchd)
    cat > "$stage/service" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key>
  <array>
    <string>$path/lowertier</string>
    <string>run</string>
    <string>-c</string>
    <string>$config</string>
  </array>
  <key>WorkingDirectory</key><string>$path</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/lowertier-default.log</string>
  <key>StandardErrorPath</key><string>/var/log/lowertier-default.log</string>
</dict>
</plist>
EOF
    plutil -lint "$stage/service"
    ;;
  systemd)
    cat > "$stage/service" <<EOF
[Unit]
Description=LowTier (%i)
After=network.target

[Service]
WorkingDirectory=$path
ExecStart="$path/lowertier" run -c "$path/config/%i.toml"
Restart=always
RestartSec=1s

[Install]
WantedBy=multi-user.target
EOF
    ;;
  openrc)
    cat > "$stage/service" <<EOF
#!/sbin/openrc-run
name="LowTier"
command="$path/lowertier"
command_args="run -c '$config'"
directory="$path"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"

depend() {
  need net
}
EOF
    ;;
esac

# Rename on the same filesystem so running processes keep their old inode.
for tool in $tools; do
  mv -f "$stage/$tool" "$path/$tool"
  if [[ ! -L $bin/$tool ]]; then ln -s "$path/$tool" "$bin/$tool"; fi
done
case "$manager" in
  launchd)
    install -m 644 "$stage/service" "$service"
    chown root:wheel "$service"
    if [[ $action == install ]]; then
      launchctl bootstrap system "$service"
    elif launchctl print "system/$label" >/dev/null 2>&1; then
      launchctl kickstart -k "system/$label"
    fi ;;
  systemd)
    install -m 644 "$stage/service" "$service"
    systemctl daemon-reload
    if [[ $action == install ]]; then
      systemctl enable --now lowertier@default
    else
      systemctl try-restart 'lowertier@*.service'
    fi ;;
  openrc)
    install -m 755 "$stage/service" "$service"
    if [[ $action == install ]]; then
      rc-update add lowertier default
      rc-service lowertier start
    elif rc-service lowertier status >/dev/null 2>&1; then
      rc-service lowertier restart
    fi ;;
esac
echo "LowTier $version installed in $path ($manager). Configuration: $config"
