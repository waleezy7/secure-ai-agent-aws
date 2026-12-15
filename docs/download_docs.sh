#!/usr/bin/env bash
# Downloads public NIST documents used as the agent's knowledge base.
set -euo pipefail
cd "$(dirname "$0")"

curl -fL -o nist_ai_rmf_100-1.pdf https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf
curl -fL -o nist_ai_600-1_genai_profile.pdf https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
curl -fL -o nist_csf_2.0.pdf https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf

echo "Downloaded NIST documents into docs/"