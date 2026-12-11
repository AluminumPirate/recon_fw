# Kali toolchain image for recon_fw (DESIGN §8). Runs as a NON-ROOT user: the CLI refuses root.
FROM kalilinux/kali-rolling

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip libcap2-bin \
        nmap bind9-dnsutils curl whois exploitdb \
        dirsearch metasploit-framework smbclient smbmap smtp-user-enum snmpcheck whatweb \
        rpcbind \
    && rm -rf /var/lib/apt/lists/*

# Raw sockets without root: ONLY cap_net_raw. Docker's default bounding set lacks NET_ADMIN, and
# a file capability outside the bounding set makes exec fail (EPERM). For -O add
# `--cap-add=NET_ADMIN` and re-run setcap with cap_net_admin.
# /usr/bin/nmap is only a wrapper script (caps on it do nothing); the real binary ships with
# cap_net_admin/cap_net_bind_service from the package, which Docker's bounding set rejects.
RUN setcap cap_net_raw+eip /usr/lib/nmap/nmap
ENV NMAP_PRIVILEGED=1

RUN useradd --create-home --uid 1000 recon
WORKDIR /opt/recon_fw
COPY pyproject.toml README.md ./
COPY recon_fw ./recon_fw
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir '.[web]'
ENV PATH="/opt/venv/bin:${PATH}"

USER recon
WORKDIR /work
# Mount the engagement dir (recon.db + artifacts/) and scope.yaml here; see README "Docker".
ENTRYPOINT ["recon_fw"]
CMD ["--help"]
