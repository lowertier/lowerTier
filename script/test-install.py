"""Run the installer without privileges, external downloads or real services."""
import os
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

SOURCE = Path(__file__).with_name("install.sh").read_text()


def exercise(manager, machine, arch):
    mac = manager == "launchd"
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        commands = root / "commands"
        commands.mkdir()
        script = root / "install.sh"
        source = SOURCE
        for prefix in ("/etc/init.d", "/etc/systemd/system", "/Library/LaunchDaemons",
                       "/usr/local/bin", "/usr/sbin", "/opt/lowertier"):
            source = source.replace(prefix, temp + prefix)
            if prefix.startswith(("/etc", "/Library")):
                (root / prefix[1:]).mkdir(parents=True)
        script.write_text(source)
        trace = root / "trace"
        env = dict(os.environ, PATH=str(commands), TRACE=str(trace), ROOT=temp)
        for tool in "sed ls install grep mkdir chmod mv rm mktemp ln readlink cat".split():
            (commands / tool).symlink_to(shutil.which(tool))

        def stub(name, body):
            file = commands / name
            file.write_text('#!/bin/bash\nset -e\necho "' + name + ' $*" >> "$TRACE"\n' + body)
            file.chmod(0o755)

        stub("id", "echo 0")
        stub("uname", 'if [[ $1 == -m ]]; then echo ' + machine +
             '; else echo ' + ("Darwin" if mac else "Linux") + '; fi')
        stub("curl", """if [[ $2 == https://api.github.com/* ]]; then
          echo '{"tag_name":"v1.2.3"}'
        else
          cat "$ROOT/test.zip" > "$4"
        fi""")
        if shutil.which("unzip"):
            (commands / "unzip").symlink_to(shutil.which("unzip"))
        else:
            import sys
            stub("unzip", sys.executable + ' -m zipfile -t "$2" >/dev/null\n' +
                 sys.executable + """ -c 'import sys,zipfile;sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))' "$2" "$3" """)
        if mac:
            stub("chown", "true")
            stub("launchctl", '[[ $1 != print || -z $STOPPED ]]')
            if shutil.which("plutil"):
                (commands / "plutil").symlink_to(shutil.which("plutil"))
            else:
                stub("plutil", "true")  # plistlib checks the generated file below
        elif manager == "systemd":
            stub("systemctl", "true")
        else:
            stub("rc-update", "true")
            stub("rc-service", '[[ $2 != status || -z $STOPPED ]]')

        def archive(version):
            with zipfile.ZipFile(root / "test.zip", "w") as z:
                z.writestr("lowertier", """#!/bin/bash
echo "$*" >> "$TRACE"
case $1 in
  init) echo '# test' > "$2" ;;
  check) ! grep -q broken "$3" ;;
  *) exit 1 ;;
esac
# """ + version)
                z.writestr("lowertier-tracker", version)

        def run(*args, fail=False):
            trace.write_text("")
            result = subprocess.run(["/bin/bash", script, *args], env=env,
                                    text=True, capture_output=True, cwd=root)
            assert (result.returncode != 0) == fail, (args, result, trace.read_text())
            return trace.read_text()

        run("help")
        for args in (("install", "--join"), ("update", "--join", "code"),
                     ("install", "--gh-proxy"), ("install", "--bad"), ("uninstall", "/")):
            run(*args, fail=True)
        archive("first")
        if machine == "arm64":
            path = root / "Test Service"
            args = [str(path), "--skip-folder-fix"]
        elif machine == "amd64":
            path = root / "parent/lowertier"
            args = [str(path.parent)]
        else:
            path = root / "opt/lowertier"
            args = []
        config = path / "config/default.toml"
        join = ["--join", "fixture"] if args else []
        log = run("install", *args, "--no-gh-proxy", *join)
        platform = "macos" if mac else "linux"
        url = f"https://github.com/lowertier/lowerTier/releases/download/v1.2.3/lowertier-{platform}-{arch}-v1.2.3.zip"
        assert "curl -fsSL " + url in log
        init = "--join fixture" if join else "--network default"
        assert f"init {config} {init}" in log
        links = root / ("usr/local/bin" if mac else "usr/sbin")
        for tool in ("lowertier", "lowertier-tracker"):
            assert (links / tool).resolve() == (path / tool).resolve()
        if mac:
            service = root / "Library/LaunchDaemons/com.lowertier.default.plist"
            plist = plistlib.loads(service.read_bytes())
            assert plist["ProgramArguments"] == [str(path / "lowertier"), "run", "-c", str(config)]
            assert plist["RunAtLoad"] and plist["KeepAlive"] and plist["WorkingDirectory"] == str(path)
            assert service.stat().st_mode & 0o777 == 0o644
            assert "chown root:wheel" in log and "launchctl bootstrap system " in log
            restart, stop = "kickstart -k system/com.lowertier.default", "bootout system/com.lowertier.default"
        elif manager == "systemd":
            service = root / "etc/systemd/system/lowertier@.service"
            assert f'ExecStart="{path}/lowertier" run -c "{path}/config/%i.toml"' in service.read_text()
            assert "enable --now lowertier@default" in log
            restart, stop = "try-restart lowertier@*.service", "stop lowertier@*.service"
        else:
            service = root / "etc/init.d/lowertier"
            subprocess.run(["/bin/sh", "-n", service], check=True)
            assert str(config) in service.read_text() and "rc-service lowertier start" in log
            restart, stop = "rc-service lowertier restart", "rc-service lowertier stop"
        original = config.read_bytes()
        extra = config.with_name("other.toml")
        extra.write_text("broken")
        archive("second")
        assert restart not in run("update", *args, fail=True)
        assert (path / "lowertier-tracker").read_text() == "first"
        extra.write_text("# valid")
        log = run("update", *args, "--gh-proxy", "https://proxy.invalid")
        assert restart in log and "https://proxy.invalid/" + url in log
        assert f"check -c {extra}" in log and f"check -c {config}" in log
        assert (path / "lowertier-tracker").read_text() == "second"
        if manager != "systemd":
            env["STOPPED"] = "1"
            assert restart not in run("update", *args)
            del env["STOPPED"]
        assert stop in run("uninstall", *args)
        assert not service.exists() and not (links / "lowertier").is_symlink()
        assert config.read_bytes() == original and extra.read_text() == "# valid"
        print(manager, machine, "passed")


if __name__ == "__main__":
    for init in ("launchd", "systemd", "openrc"):
        for cpu, artifact in (("amd64", "x86_64"), ("x86_64", "x86_64"),
                              ("arm64", "aarch64"), ("aarch64", "aarch64")):
            exercise(init, cpu, artifact)
