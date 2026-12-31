# whywait

Tells you what a stuck command is waiting for.

When a command sits there doing nothing, open another terminal and run `whywait`:

![npm install hangs in one terminal. In a second one, whywait npm says it is trying to connect to 10.255.255.1, which hasn't answered yet.](docs/demo.gif)

```
> whywait setup
python3.13 setup.py  (pid 17656, started 10 seconds ago)
  Waiting for you to type something.
  It has been waiting for at least 10 seconds.
  Go to its terminal and answer. The question may have scrolled away.
```

It works on 64-bit Windows 11, and the tests also run on Windows Server 2022 and 2025. It should work
on Windows 10 too, but that hasn't been tried. Linux and Mac aren't done yet. It doesn't matter what
the stuck program is written in, and you don't need to be an administrator to look at your own
programs.

## Installing

Download `whywait.exe` from the [latest release](https://github.com/Davethelegend/whywait/releases/latest)
and put it in a folder on your PATH. There is nothing else to install.

The exe isn't signed, so Windows may warn you that it comes from an unknown publisher. Antivirus
programs may also be wary of it, because it looks inside other programs to see what they are waiting
for. Norton slows down the first runs of a new copy, and its window froze once while whywait was being
tested over and over. If yours blocks it, please open an issue and say which one you use.

If you'd rather build it yourself, get [Rust](https://rustup.rs) and run:

```
cargo install --git https://github.com/Davethelegend/whywait
```

## Using it

```
whywait            look at the commands running in your other terminals
whywait npm        look at npm
whywait 4120       look at process 4120
whywait -v npm     also show every thread and the functions it is in
whywait --json     print the answer as JSON
```

If the command started other programs, whywait follows them down to the one that is really waiting,
so `git clone` can end up at `git-remote-http`.

## What it can spot

- waiting for you to type something, use a window or answer the admin prompt
- a console paused because text is selected in it
- a file that another program has locked, and which program that is
- a server that hasn't replied, a connection that hasn't opened, or a slow name lookup
- a lock shared with another program
- a program it started, or one it reads from or writes to
- a sleep, a paused process, or a server that is only waiting for visitors
- not stuck at all, just busy

## Where it falls short

- When a program waits on something inside itself, such as its own lock, Windows can't say what it
  is. whywait says so and doesn't guess.
- Programs that come with Git Bash, such as `bash` and `cat`, hide what they wait for. Ordinary
  Windows programs started from Git Bash work fine.
- "Most likely" and "probably" mean it worked the answer out from open connections or the console,
  not from the exact call the program is in. Node programs are usually like this.
- A program that retries with short sleeps looks like it is sleeping.
- Waiting times are the least it could be. Antivirus programs can make Windows start counting again.
- Programs running as administrator can only be looked at from an administrator terminal.

## How it works

It asks Windows which system call each thread is in, how long it has been there and what it was
given to wait for, then reads the list of functions that led there. It never changes or stops the
other program and sends nothing over the network. Passwords and tokens on the command line are
covered up where it recognises them, but check before you post the output somewhere.

Looking at a thread restarts Windows' own count of how long it has waited, so whywait keeps the
real start times in `whywait-seen.txt` in your temp folder. The file only holds numbers.

## Tests

```
cargo test
```

The tests start `examples/stuck.rs`, which gets stuck in a dozen different ways, and check what
whywait says about each one.

MIT licence.
