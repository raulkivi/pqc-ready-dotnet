# README GIF

Last changed: 2026-12-04 · Source: https://github.com/raulkivi/pqc-ready-dotnet

`render.py` draws `script.json` as terminal frames with Pillow and assembles `docs/pqc-ready.gif` with ffmpeg. The scan output in the script is a real run on `samples/Legacy`; refresh it when the console format changes.

```sh
pip install pillow
python docs/gif/render.py docs/gif/script.json docs/pqc-ready.gif
```
