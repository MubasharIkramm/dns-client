# DNS Client

A DNS client written in C that communicates directly with DNS servers using UDP sockets.

## Features

- Constructs DNS query packets
- Sends requests to DNS servers using UDP
- Parses DNS responses
- Supports timeout and retry handling
- Resolves domain names to IP addresses

## Technologies

- C
- Linux
- UDP Sockets
- Computer Networking

## Build

```bash
gcc -Wall -Wextra -O2 my-dns-client.c -o my-dns-client
```

## Run

```bash
./my-dns-client google.com
```

## Example

```text
google.com -> 172.x.x.x
```
