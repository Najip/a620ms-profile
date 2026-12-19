# BIOSTAR A620MS profile menu patch

An experimental Python tool for inspecting and changing the hidden AMD Overclocking profile menu in BIOSTAR A620MS firmware. Runs offline with Python 3.9+ and its standard library.

**Hardware status: untested. Do not flash the generated files.** The patch changes a menu condition. Nobody has verified here that the board uses this particular form, that the profile actions work, or that the board would accept or boot a rebuilt image. A failed firmware update can leave the board unable to boot.

## Inspect a download

Get an original, uncompressed `.BSS` from [BIOSTAR's A620MS downloads](https://www.biostar.com.tw/app/en/mb/introduction.php?S_ID=1153&data-type=DOWNLOAD). Keep its original filename. No administrator access or hardware connection is needed.

```powershell
git clone https://github.com/Najip/a620ms-profile.git
cd a620ms-profile
python a620ms_profile.py "$HOME/Downloads/A62DQB18.BSS"
```

The default run prints the input SHA-256 and the location of the menu condition inside the extracted AodDxe PE32 body. It writes nothing. The offset is **relative to the module**, never a raw BIOS offset.

## Generate local analysis files

Choose one mode. Output goes beside the input and existing files are never overwritten.

```powershell
python a620ms_profile.py "$HOME/Downloads/A62DQB18.BSS" --patch-module
python a620ms_profile.py "$HOME/Downloads/A62DQB18.BSS" --rebuild-lab
```

- `--patch-module` produces `.AodDxe.experimental.pe32`, just the modified driver body.
- `--rebuild-lab` produces `.offline-lab.bin`, a 32 MiB image for offline comparison. It requires a listed original hash. It recompresses the nested volume, updates section and FFS lengths and the FFS header checksum, then reopens the result to compare decompressed bytes. Recompression changes many bytes on disk.
- Neither mode writes to hardware, signs firmware, verifies platform authentication, or changes signature enforcement. Repacking can invalidate vendor integrity checks. Structural success cannot establish bootability.

## What changes

Inside AodDxe (FFS GUID `442ba91e-b0a8-499f-94f7-2e922c9aae0d`), one AMD form contains a UEFI IFR `SuppressIf` with a constant true condition. The patch changes the UINT64 value from 1 to 0. That one group contains all three actions.

| Action | Question ID |
| --- | --- |
| Load Last Saved Setting | `0x1025` |
| Load Profile | `0x1024` |
| Save Profile | `0x1023` |

The help strings refer to AMD overclocking settings and external file storage. Full BIOS backups, fan curves, boot order and cross-version profile compatibility are unconfirmed. Do not reuse saved settings across releases. A separate AMD form may be active on the board.

## Tested stock images

| Original file | PE32 offset | Input SHA-256 |
| --- | --- | --- |
| A62DQ924.BSS | `0x59DC1` | `1e6f9620741d4979e2f4306dfed6059aae5474d11c6ec541b06543261ea661c3` |
| A62DQB18.BSS | `0x59BC1` | `9aae02034b737f5a6dc832abfe58cbabdc35a09f08930c3cd61289ae5551d9c0` |

These are fingerprints of the downloads used for testing. They are not vendor signatures.

## Future BIOS updates

Run the default command with the new filename. The tool locates the driver by GUID and UI name, checks the embedded board and version, walks IFR scopes and requires a unique match for the action group. It assumes the observed A620MS volume layout. It stops on an unfamiliar layout, a conflicting known hash, or a changed group.

A new version with a matching structure can produce a patched module. Full lab rebuild support requires review of the stock release, recording its hash in `KNOWN`, and adding an integration test for its independently checked offset. To report a new version, include the filename, source URL, SHA-256 and console output. Please keep firmware files and personal dumps out of issues and pull requests.

## Tests

Run synthetic tests without any vendor files. Two integration tests skip by default.

```sh
python -m unittest -v
```

For the complete suite, put both original downloads in one directory. In PowerShell:

```powershell
$env:A620MS_BIOS_DIR = "$HOME/Downloads"
python -m unittest -v
```

On Linux or macOS:

```sh
A620MS_BIOS_DIR="$HOME/Downloads" python3 -m unittest -v
```

The integration tests check board/version rejection, the one-byte decompressed difference, original file preservation, unchanged surrounding regions and rejection of a second patch. No firmware binaries are distributed.

Independent project. No affiliation with BIOSTAR or AMD.
