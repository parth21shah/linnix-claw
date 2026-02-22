#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# Linnix-Claw Settlement — Actual User Test
#
# This is NOT a unit test. It simulates what a real user does:
#   1. Start a local blockchain
#   2. Deploy contracts
#   3. Act as Agent A (buyer) and Agent B (worker)
#   4. Walk through honest task, adversarial attack, dispute
#   5. Verify everything with human-readable output
#
# Usage:  bash scripts/user_test.sh
# ═══════════════════════════════════════════════════════════════════
set -euo pipefail

export PATH="/home/linuxbrew/.linuxbrew/opt/node@22/bin:$PATH"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

PASS=0
FAIL=0

check() {
  local label="$1"
  local condition="$2"
  if eval "$condition"; then
    echo -e "  ${GREEN}✔${NC} $label"
    PASS=$((PASS + 1))
  else
    echo -e "  ${RED}✗${NC} $label"
    FAIL=$((FAIL + 1))
  fi
}

section() {
  echo ""
  echo -e "${BOLD}${CYAN}═══ $1 ═══${NC}"
}

narrate() {
  echo -e "  ${DIM}$1${NC}"
}

# ── Start local Hardhat node in background ─────────────────────
section "Starting local Hardhat node"
npx hardhat node --hostname 127.0.0.1 --port 8545 > /tmp/hardhat-node.log 2>&1 &
NODE_PID=$!
trap "kill $NODE_PID 2>/dev/null; exit" EXIT INT TERM

# Wait for it
for i in $(seq 1 20); do
  if curl -s http://127.0.0.1:8545 -X POST -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' > /dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
echo -e "  ${GREEN}✔${NC} Hardhat node running (PID $NODE_PID)"

# ── Deploy contracts ───────────────────────────────────────────
section "Deploying contracts to local node"
DEPLOY_OUTPUT=$(npx hardhat run scripts/deploy.js --network localhost 2>&1)
echo "$DEPLOY_OUTPUT" | grep -E '(AgentRegistry|TaskSettlement|StakeBond):' | sed 's/^/  /'

REGISTRY=$(echo "$DEPLOY_OUTPUT" | grep 'AgentRegistry:' | awk '{print $NF}')
SETTLEMENT=$(echo "$DEPLOY_OUTPUT" | grep 'TaskSettlement:' | awk '{print $NF}')
BOND=$(echo "$DEPLOY_OUTPUT" | grep 'StakeBond:' | awk '{print $NF}')

check "All 3 contracts deployed" "[[ -n '$REGISTRY' && -n '$SETTLEMENT' && -n '$BOND' ]]"

# ── Run the full user journey via Hardhat script ───────────────
section "Running user journey"
RESULT=$(npx hardhat run scripts/user_journey.js --network localhost 2>&1)
echo "$RESULT"

# Count checks from the script output
SCRIPT_PASS=$(echo "$RESULT" | grep -c '✔' || true)
SCRIPT_FAIL=$(echo "$RESULT" | grep -c '✗' || true)
PASS=$((PASS + SCRIPT_PASS))
FAIL=$((FAIL + SCRIPT_FAIL))

# ── Summary ────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}═══════════════════════════════════════${NC}"
echo -e "${BOLD}  User Test Results: ${GREEN}${PASS} passed${NC}  ${RED}${FAIL} failed${NC}"
echo -e "${BOLD}═══════════════════════════════════════${NC}"
echo ""

if [[ $FAIL -gt 0 ]]; then
  exit 1
fi
