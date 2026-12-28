# The two test machines for vol3-terminals, and the tools that boot them. Used by build.sh.

FROM --platform=linux/amd64 ubuntu:24.04 AS machine
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      curl iproute2 kmod netcat-openbsd openssh-client openssh-server procps python3 sudo tmux \
 && rm -rf /var/lib/apt/lists/*
COPY accounts.sh sshd.conf /tmp/
RUN sh /tmp/accounts.sh && mv /tmp/sshd.conf /etc/ssh/sshd_config.d/demo.conf && rm /tmp/accounts.sh
COPY init /init
RUN chmod +x /init

# The machine whose memory is saved. It holds none of the commands that will be typed.
FROM machine AS victim

# The machine the commands are typed from. It also plays web2, the next machine along.
FROM machine AS attacker
COPY typing.py /typing.py

# dwarf2json makes the kernel symbol table that Volatility needs.
FROM golang:1.23 AS dwarf2json
RUN go install github.com/volatilityfoundation/dwarf2json@v0.9.0

# Everything guest.sh needs: QEMU, disk tools, and dwarf2json.
FROM ubuntu:24.04 AS tools
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl e2fsprogs python3 qemu-system-x86 xz-utils \
 && rm -rf /var/lib/apt/lists/*
COPY --from=dwarf2json /go/bin/dwarf2json /usr/local/bin/dwarf2json
