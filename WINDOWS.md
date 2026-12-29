# rbw on Windows

A port of [rbw](https://github.com/doy/rbw) 1.15.0 to Windows, with extra commands for whole-vault work.

- Install with [Scoop](https://scoop.sh): `scoop bucket add biker2000on https://github.com/biker2000on/scoop-bucket`, then `scoop install biker2000on/rbw`.
- Build: `cargo build --release`. Keep `rbw.exe` and `rbw-agent.exe` together.
- Test: `node tests/windows.cjs` and `node tests/edit.cjs`. They use a local stand-in server with made-up data and a throwaway profile.
- Typed use needs a pinentry program: `rbw config set pinentry <path to pinentry-w32.exe>`.
- The agent listens on a named pipe that only the current Windows user can open. Other programs can't read its memory.
- Not on Windows: the SSH agent.

New commands: `folders`, `folder add|rename|remove`, `move`, `collections`. For programs: `vault` (whole vault as JSON), `apply` (a list of changes, see `src/vault.rs`), `export` (whole items by id, passkeys included), `file` (save, add or remove an attached file), `open` (unlock from standard input) and `keep-open`.

`key` prints the vault's own key when given the master password, and `open` takes `{key}` instead of a password on a computer that is already signed in. `apply` has `archive` and `unarchive`.

`vault` also lists Sends with their links, and `apply` can add, change and remove them, and import many items at once. `export` takes `{ids, password, skip}` as well as a list: with the master password it includes items that ask for it again.
Needs mio 1.2.4 or newer: older versions corrupt memory when pipe clients come and go quickly, which crashed the agent.
The Unix side of the changed files has not been compiled since the port.
`vault` also says which passkeys an item holds (`passkeyList`, never the key), and `apply` has a `passkey` change that adds one or updates its counter, and a `removePasskey` change that takes one out. `replace` gives an item the contents of an exported one and keeps its place, files and history.
