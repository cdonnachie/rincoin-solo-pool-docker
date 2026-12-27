# Rincoin solo pool: a stratum v1 server for RinHash CPU miners and its page. Python with aiohttp,
# plus blake3 and argon2-cffi for RinHash. Debian slim, where both have ready-built wheels for
# amd64 and arm64.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="Rincoin Solo Pool" \
      org.opencontainers.image.source="https://github.com/cdonnachie/rincoin-solo-pool-docker" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
 && install -d -o 1000 -g 1000 /data
COPY rinpool ./rinpool
# Stop here if RinHash does not reproduce the hash of Rincoin's genesis block
RUN python -c "from rinpool.consensus import pow_hash; \
h = bytes.fromhex('01000000' + '00' * 32 + 'adcd471c60b9dc56b5dc049e567106388fdf078f936a722b42edd23085c09085' + '00e8e467ffff001f28850000'); \
assert pow_hash(h)[::-1].hex() == '000096bdd6e4613ca89b074ebd6f609aba6fe3f868b34ee79380aa3bc7a8c9db', 'RinHash mismatch'"

ENV PYTHONUNBUFFERED=1 DATA_DIR=/data
USER 1000:1000
# Stratum, page
EXPOSE 54331 3000
CMD ["python", "-m", "rinpool"]
