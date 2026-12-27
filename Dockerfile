FROM mitmproxy/mitmproxy:latest

WORKDIR /app
COPY smart_proxy.py selftest.py /app/
# A broken image fails here and never replaces the running one.
RUN ["python3", "/app/selftest.py"]

EXPOSE 8080 1080

ENTRYPOINT ["mitmdump", "--mode", "regular@8080", "--mode", "socks5@1080", "-s", "/app/smart_proxy.py", "--set", "confdir=/ca", "--set", "connection_strategy=lazy", "--set", "upstream_cert=false", "--set", "block_global=false", "--set", "tcp_timeout=35", "--set", "rawtcp=false", "--set", "websocket=false"]
