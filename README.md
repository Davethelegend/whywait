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

It works on 64-bit Windows 11 and on Linux. It should work on Windows 10 too, but that hasn't been
tried. On Linux it has been tried on Ubuntu 22.04 and 24.04, and on Arch under WSL. Mac isn't done
yet. It doesn't matter what the stuck program is written in, and you don't need to be an administrator
or root to look at your own programs.

## Installing

### Windows

Download `whywait.exe` from the [latest release](https://github.com/Davethelegend/whywait/releases/latest)
and put it in a folder on your PATH. There is nothing else to install.

The exe isn't signed, so Windows may warn you that it comes from an unknown publisher. Antivirus
programs may also be wary of it, because it looks inside other programs to see what they are waiting
for. Norton slows down the first runs of a new copy, and its window froze once while whywait was being
tested over and over. If yours blocks it, please open an issue and say which one you use.

### Linux

Download `whywait-linux-x86_64.tar.gz` from the same page, unpack it and put `whywait` somewhere on
your PATH, such as `~/.local/bin`. It is for 64-bit Intel and AMD processors and needs no other
packages.

### From source

Get [Rust](https://rustup.rs) and run:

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
- a terminal paused by Ctrl+S, or by selecting text on Windows
- a file that another program has locked, and which program that is
- a server that hasn't replied, a connection that hasn't opened, or a slow name lookup
- a lock shared with another program
- a program it started, or one it reads from or writes to
- a sleep, a paused process, a loop that keeps retrying, a program watching files for changes, or a
  server that is only waiting for visitors
- not stuck at all, just busy

## Where it falls short

- When a program waits on something inside itself, such as its own lock, the system can't say
  what it is. whywait says so and doesn't guess.
- On Windows, programs that come with Git Bash, such as `bash` and `cat`, hide what they wait for. Ordinary
  Windows programs started from Git Bash work fine.
- "Most likely" and "probably" mean it worked the answer out from open connections or the console,
  not from the exact call the program is in. Node programs are usually like this.
- A program that retries with short sleeps looks like it is sleeping.
- Waiting times are the least it could be. Antivirus programs can make Windows start counting again.
- Programs running as administrator can only be looked at from an administrator terminal. On Linux,
  other users' programs need `sudo whywait`.
- On Linux it only shows the address of a site and not its name, and most systems tell root a little
  more than they tell you, so you may see "probably" where root gets a definite answer.

## How it works

On Windows, it asks which system call each thread is in, how long it has been there and what it was
given to wait for, then reads the list of functions that led there. On Linux, it reads the same kind of
thing from `/proc`: the kernel function each thread waits in, and the files, pipes, locks and
connections the program has open.

It never changes or stops the
other program and sends nothing over the network. Passwords and tokens on the command line are
covered up where it recognises them, but check before you post the output somewhere.

On Windows, looking at a thread restarts the count of how long it has waited, so whywait keeps the
real start times in `whywait-seen.txt` in your temp folder. The file only holds numbers.

## Tests

```
cargo test
```

The tests start `examples/stuck.rs`, which gets stuck in a dozen different ways, and check what
whywait says about each one.

MIT licence.
