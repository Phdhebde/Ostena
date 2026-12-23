#!/usr/bin/env bash
# A native RDP session of the M3 demonstration (lab/demo-m3.sh) with a free
# client, FreeRDP, a tool of the lab only: opens the desktop on a virtual
# display, leaves SConfig for a command line, types a command that writes a
# file on the target, copies a file and a text each way (a folder of the
# workstation as a drive, the clipboard), takes pictures, closes the window.
#
#   native-rdp.sh <name> <output-dir> < arguments
#
# On standard input, the arguments of xfreerdp, one per line (the one-time
# password never appears in the list of processes). The certificates are
# verified against the store of the machine, never ignored: a refusal is a
# failure.
#
# OSTENA_DEMO_TYPED: the file the command writes on the target; its content
# is the base name of the file, without extension. Beside it, "-depot" is
# the file taken from the workstation and "-colle" the text of its
# clipboard ("depot-" and "colle-" before the same name).
#
# Writes <name>-*.png, <name>.webm in the output directory and prints
# "first_image_ms <n>", "from_drive <content>" and "from_clipboard <text>",
# what came back from the target. Exit code 0 when a desktop was shown.
set -euo pipefail
name="${1:?name}"
out="${2:?output directory}"
typed="${OSTENA_DEMO_TYPED:?file to write on the target}"
content="${typed##*\\}"
content="${content%.txt}"
work="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2> /dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT
cat > "$work/args"
mkdir "$work/poste"
printf 'depot-%s\r\n' "$content" > "$work/poste/depot.txt"
printf '%s\n' "/drive:poste,$work/poste" +clipboard >> "$work/args"

exec 3> "$work/display"
Xvfb -displayfd 3 -screen 0 1280x800x24 -nolisten tcp > /dev/null 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do [ -s "$work/display" ] && break; sleep 0.1; done
DISPLAY=":$(cat "$work/display")"
export DISPLAY
if command -v ffmpeg > /dev/null; then
  ffmpeg -loglevel error -y -f x11grab -framerate 10 -video_size 1280x800 -i "$DISPLAY" \
    -c:v libvpx -b:v 800k -deadline realtime "$out/$name.webm" < /dev/null > "$work/ffmpeg.log" 2>&1 &
  recorder=$!
fi
picture() { import -window root "$1"; }
t0=$(date +%s%3N)
# The message of the RD Gateway (the notice about recording) waits for the
# agreement of the user: given here on standard input, as on a terminal.
mkfifo "$work/answer"
sleep 600 > "$work/answer" &
pids+=($!)
xfreerdp3 /args-from:fd:4 4< "$work/args" < "$work/answer" > "$work/client.log" 2>&1 &
client=$!
echo Y > "$work/answer"
pids+=("$client")

# The desktop is there when the picture has text or several colours: a
# console window is black and white, an empty display is one colour.
shown=0
for _ in $(seq 1 300); do
  kill -0 "$client" 2> /dev/null || break
  picture "$work/now.png" || true
  if [ "$(identify -format %k "$work/now.png" 2> /dev/null || echo 1)" -gt 8 ]; then shown=1; break; fi
  sleep 0.1
done
t1=$(date +%s%3N)
if [ "$shown" = 1 ]; then
  echo "first_image_ms $((t1 - t0))"
  sleep 12
  picture "$out/$name-1-bureau.png"
  window="$(xdotool search --onlyvisible --class freerdp | tail -n 1 || true)"
  [ -z "$window" ] || { xdotool windowfocus "$window" || true; xdotool mousemove --window "$window" 400 300 click 1 || true; }
  # SConfig: 15 leaves it for a command line; there, 15 does no harm.
  xdotool type --delay 80 15
  xdotool key Return
  sleep 6
  xdotool type --delay 60 "cmd /c \"echo $content>$typed\""
  xdotool key Return
  sleep 3
  picture "$out/$name-2-texte.png"
  # The functions of the rule: the drive, then the clipboard, both ways.
  xdotool type --delay 60 "copy '\\\\tsclient\\poste\\depot.txt' '${typed%.txt}-depot.txt'"
  xdotool key Return
  sleep 2
  xdotool type --delay 60 "copy '$typed' '\\\\tsclient\\poste\\retour.txt'"
  xdotool key Return
  sleep 2
  printf 'colle-%s' "$content" | xclip -selection clipboard > /dev/null 2>&1
  sleep 2
  xdotool type --delay 60 "Get-Clipboard | Set-Content '${typed%.txt}-colle.txt'"
  xdotool key Return
  sleep 2
  xdotool type --delay 60 "Set-Clipboard 'copie-$content'"
  xdotool key Return
  sleep 2
  echo "from_drive $(tr -d '\r\n' < "$work/poste/retour.txt" 2> /dev/null || true)"
  echo "from_clipboard $(timeout 5 xclip -o -selection clipboard 2> /dev/null || true)"
  picture "$out/$name-3-fonctions.png"
  sleep 1
fi
kill "$client" 2> /dev/null || true
wait "$client" 2> /dev/null || true
if [ -n "${recorder:-}" ]; then kill -INT "$recorder" 2> /dev/null || true; wait "$recorder" 2> /dev/null || true; fi
# Without the secrets of the arguments, whatever the client printed.
grep -E '^/(p|password):' "$work/args" | sed 's/^[^:]*://' > "$work/secrets" || true
sed -n 's/^gatewayaccesstoken:s://p' "$out/$name.rdp" 2> /dev/null | tr -d '\r' >> "$work/secrets" || true
if [ -s "$work/secrets" ]; then grep -vFf "$work/secrets" "$work/client.log" > "$out/$name-client.txt" || true; else cp "$work/client.log" "$out/$name-client.txt"; fi
if [ "$shown" != 1 ]; then tail -n 25 "$out/$name-client.txt" >&2; exit 1; fi
