# macOS on a Raspberry Pi 5

The Docker image ([README](../README.md#running-in-docker)) runs macOS on a plain arm64 Linux, no
Android. **Experimental, and not yet tried on a Pi.** The Pi's GPU is below the floor
([gpu/README.md](../gpu/README.md#requirements)), so the CPU draws everything: expect it to be slow.

## What it needs

- A Pi 5 with 8 GB of memory or more (16 GB is better), a 64-bit system, and Docker.
- 65 GB free on an SSD. The first start downloads 14 GB from Apple and unpacks it.
- 4 KiB memory pages, as phones have. Raspberry Pi OS starts a Pi 5 with 16 KiB ones, which ikernel
  has not been tried with. Add `kernel=kernel8.img` to `/boot/firmware/config.txt`, start the Pi
  again, and `getconf PAGESIZE` says `4096`.

## Starting it

Build the image on the Pi, from this repository's folder:

```sh
docker build -t idroid .
docker run --rm -it --security-opt seccomp=unconfined \
  -e IDROID_DEVICE=MacBookAir10,1 \
  -p 127.0.0.1:8080:8080 -v idroid-data:/data idroid
```

Then open <http://127.0.0.1:8080> on the Pi. The page takes the browser's mouse and keyboard. The
account is `darwin`, its password `darwin`.

The page has no password of its own, so whoever can open it controls the Mac. To use it from another
computer, leave the address as it is and go through SSH: `ssh -L 8080:127.0.0.1:8080 PI`.

## Names of web sites, and typing beyond the keys

Two small programs that run inside macOS are built on a Mac, and the Android package has them: one
answers DNS for programs that use Network.framework, the other takes text. Unpack an iDroid APK and
add its folder to `docker run`:

```sh
unzip iDroid.apk 'assets/daemons-mac/*'
docker run ... -v "$PWD/assets/daemons-mac:/opt/idroid/guest:ro" ... idroid
```

## Settings

| Variable | Meaning |
| --- | --- |
| `IDROID_PANEL` | The screen, `WIDTHxHEIGHT@PPI` (default `1280x800@144`; fewer pixels are faster, below 1280x720 macOS shows none) |
| `IDROID_REFRESH` | Pictures a second at most (default `60`; `30` leaves the CPU more) |
| `IDROID_ARGS` | More [`ikernel` options](development.md#ikernel-cli-options), such as `--log missing` |

macOS is kept in `mac/` of the volume, beside an iPhone's system, and each has its own data.

There is no sound in the page yet: the speaker's link is on port 27043 (`tools/panel.py listen`).
