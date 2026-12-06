# One image for every testbed role (victim, router, clients, attackers, capture).
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping ethtool tcpdump hping3 nmap iperf3 curl nginx-light procps coreutils gawk nftables tcpreplay \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/ /tb/
RUN sed -i 's/\r$//' /tb/*.sh && chmod +x /tb/*.sh
