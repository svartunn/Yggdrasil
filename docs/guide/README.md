# The user guide

`Yggdrasil-User-Guide.pdf` is built from `user-guide.md` (a small Markdown
subset: headings, paragraphs, lists, tables, code blocks and images) by
`scripts/build-guide.py`:

```sh
pip install reportlab
python3 scripts/build-guide.py
```

It uses Noto Sans when it's installed, else the PDF built-in fonts.

## Screenshots

The images in `images/` come from the window's snapshot mode, with made-up data
(`YGG_SNAP_FIXTURE=1`: documentation addresses and example names). The Servers
page and the Status page's "This computer" section still read the saved servers
and `~/.ssh` of whoever runs it, so take them with a made-up home folder, never
your own:

```sh
H=$(mktemp -d); mkdir -p "$H/.ssh" "$H/.config/yggdrasil"; chmod 700 "$H/.ssh" "$H/.config/yggdrasil"
ssh-keygen -q -t ed25519 -N "" -C laptop -f "$H/.ssh/lab_device"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$H/hostkey"
echo "ygg.example.lan $(cut -d' ' -f1,2 "$H/hostkey.pub")" > "$H/.ssh/known_hosts"; rm "$H"/hostkey*
printf '{"default":"lab","servers":[{"name":"lab","destination":"ratatoskr@ygg.example.lan","identity":"%s/.ssh/lab_device"}]}\n' "$H" \
  > "$H/.config/yggdrasil/servers.json"; chmod 600 "$H/.config/yggdrasil/servers.json"

cargo build -p ygg-ui
env -u SSH_AUTH_SOCK HOME="$H" XDG_CONFIG_HOME="$H/.config" YGG_SNAP_FIXTURE=1 \
  target/debug/yggdrasil-gui --snap status.png --scene status --size 1320x2300
```

Scenes: `overview`, `hosts`, `runs`, `playbooks`, `status`, `schedules`, `abom`,
`docker`, `servers`, `extension`. `YGG_SNAP_DIALOG` opens a dialog (`add`,
`retry`, `playbook-new`, `group`, and on `extension`, `settings` and `action`,
…) and `YGG_SNAP_HOST=<ip>,<ip>` selects hosts. The guide's images are the
snapshots scaled to 1400 pixels wide (`magick x.png -resize 1400x x.png`).
