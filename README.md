# NetBoX — Peer-to-Peer File Sharing

NetBoX is a C11 client for a computer networks course at Instituto Superior
Técnico. It uses a directory server to discover published files and transfers
files directly between peers. Each running client can serve files while
processing commands.

| Connection | Transport | Purpose |
| --- | --- | --- |
| Client to directory server | UDP | Sign in, publish, list and locate peers |
| Client to directory server | TCP | Look up file versions |
| Client to client | TCP | Transfer file contents |

## Build and smoke test

On Linux or WSL, install GCC and Make, then run the following from the repository root.

~~~sh
make
printf 'exit\n' | ./user -m 58010 -n 127.0.0.1
~~~

This starts and exits a local client without requiring a directory server.
Choose a different port if 58010 is occupied. Run make clean to remove build
artifacts and use a clean checkout before diagnosing build problems.

## Share a file between two clients

Use a reachable NetBoX directory server and separate working directories for
the publisher and receiver. In the commands below, DS_IP is the server's IPv4
address and DS_PORT is its port. The receiver must be able to reach the TCP
port advertised by the publisher.

From the repository root, start the publisher in the first terminal.

~~~sh
mkdir -p demo/publisher
cd demo/publisher
printf '%s\n' 'Hello, NetBoX!' > demo.txt
../../user -m 58010 -n "$DS_IP" -p "$DS_PORT"
~~~

Enter the following at its prompt using your own course account credentials.
Leave this client running.

~~~text
login UID PASSWORD
publish demo.txt example
~~~

From the repository root in another terminal, launch the receiver.

~~~sh
mkdir -p demo/receiver
cd demo/receiver
../../user -m 58011 -n "$DS_IP" -p "$DS_PORT"
~~~

List the versions, choose an available publisher UID and download the file.

~~~text
list
versions demo.txt
where demo.txt PUBLISHER_UID
get demo.txt
~~~

Downloads are saved in the current directory and refuse to overwrite existing
files. The receipt of file bytes is bounded by the advertised size and a final
protocol terminator. Use remove to withdraw a publication and log out before
exiting an authenticated session.
