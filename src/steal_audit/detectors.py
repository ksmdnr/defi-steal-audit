"""Direct-steal detectors.

Each detector looks for one vulnerability class that lets an attacker take
funds directly, without needing a favourable market or an honest counterparty
to make a mistake first. The detectors are intentionally conservative: they
prefer missing an exotic variant over flagging safe code, because their job
is to produce leads that survive manual review.

Out of scope by design: arbitrage and MEV, economic-model and tokenomics
critiques, governance/centralisation opinions, and gas or style linting.
See ``docs/methodology.md`` for the full taxonomy.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .solidity import Contract, Function, parse_file, parse_source

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    """A single detector hit, ready for reporting."""

    detector_id: str
    severity: str
    file: str
    line: int
    function: str
    title: str
    scenario: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


_ACCESS_MODIFIERS = {
    "onlyowner",
    "onlyrole",
    "onlyadmin",
    "onlygovernance",
    "onlyminter",
    "onlyoperator",
    "onlyguardian",
    "onlykeeper",
    "onlypauser",
    "onlymanager",
    "requiresauth",
    "auth",
}

_ACCESS_BODY_PATTERNS = (
    re.compile(r"msg\.sender\s*=="),
    re.compile(r"msg\.sender\s*!="),
    re.compile(r"_checkOwner\s*\("),
    re.compile(r"_checkRole\s*\("),
    re.compile(r"hasRole\s*\("),
    re.compile(r"require\s*\(\s*msg\.sender\b"),
)


def _has_access_control(fn: Function) -> bool:
    if any(mod.lower() in _ACCESS_MODIFIERS for mod in fn.modifiers):
        return True
    return any(pattern.search(fn.body) for pattern in _ACCESS_BODY_PATTERNS)


def _finding(
    detector_id: str,
    severity: str,
    contract: Contract,
    fn: Function | None,
    line: int,
    title: str,
    scenario: str,
    fix: str,
) -> Finding:
    return Finding(
        detector_id=detector_id,
        severity=severity,
        file=contract.file,
        line=line,
        function=fn.name if fn else contract.name,
        title=title,
        scenario=scenario,
        fix=fix,
    )


# ---------------------------------------------------------------------------
# 1. unprotected-mint
# ---------------------------------------------------------------------------

_PRIVILEGED_NAME = re.compile(r"(mint|burn|withdraw|sweep|rescue|drain)", re.IGNORECASE)
_SELF_SERVICE_DEBIT = re.compile(r"\b\w+\s*\[\s*msg\.sender\s*\]\s*(-=|=)")


def detect_unprotected_mint(contract: Contract) -> list[Finding]:
    """Privileged value-moving functions callable by anyone.

    A public/external mint, burn, withdraw, sweep, rescue or drain with no
    access-control modifier and no ``msg.sender`` guard is a direct steal:
    the first caller takes or destroys the funds. Two deliberate exemptions
    keep the detector quiet on safe code:

    * self-service withdrawals that debit ``balances[msg.sender]`` (the
      caller can only take their own funds), and
    * self-burns with no account parameter (the caller burns only their own
      tokens).
    """
    findings: list[Finding] = []
    for fn in contract.functions:
        if fn.is_constructor or fn.visibility not in ("public", "external"):
            continue
        name_match = _PRIVILEGED_NAME.search(fn.name)
        if not name_match:
            continue
        if _has_access_control(fn):
            continue
        kind = name_match.group(1).lower()
        if kind == "withdraw" and _SELF_SERVICE_DEBIT.search(fn.body):
            continue
        if kind == "burn":
            address_params = [
                p for p in fn.param_names() if re.search(rf"\baddress\b[^,]*\b{p}\b", fn.params)
            ]
            burns_other = any(
                re.search(rf"_burn\s*\(\s*{p}\b", fn.body)
                or re.search(rf"\b\w+\s*\[\s*{p}\s*\]\s*(-=|=)", fn.body)
                for p in address_params
            )
            if not burns_other:
                continue
        severity = "high" if kind == "burn" else "critical"
        findings.append(
            _finding(
                "unprotected-mint",
                severity,
                contract,
                fn,
                fn.line,
                f"Unprotected {kind} function '{fn.name}'",
                (
                    f"'{fn.name}' is {fn.visibility} and moves value, but has no "
                    "access-control modifier and no msg.sender guard. Any account "
                    "can call it and mint, burn, or withdraw funds that are not theirs."
                ),
                (
                    "Gate the function with an access-control modifier (onlyOwner, "
                    "onlyRole) or an explicit require(msg.sender == <privileged>) check, "
                    "and remove the function entirely if it is not needed in production."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 2. unbounded-mint
# ---------------------------------------------------------------------------

_CAP_PATTERNS = (
    re.compile(r"\bmaxSupply\b"),
    re.compile(r"\bMAX_SUPPLY\b"),
    re.compile(r"\bsupplyCap\b"),
    re.compile(r"\bSUPPLY_CAP\b"),
    re.compile(r"\bcap\b"),
    re.compile(r"\btotalSupply\b[^;{}]*(?:<=|<)\s*\w"),
)


def detect_unbounded_mint(contract: Contract) -> list[Finding]:
    """Mint functions with no supply-cap comparison."""
    findings: list[Finding] = []
    for fn in contract.functions:
        if fn.is_constructor or "mint" not in fn.name.lower():
            continue
        if fn.visibility not in ("public", "external"):
            continue
        if any(pattern.search(fn.body) for pattern in _CAP_PATTERNS):
            continue
        findings.append(
            _finding(
                "unbounded-mint",
                "high",
                contract,
                fn,
                fn.line,
                f"Mint function '{fn.name}' has no supply cap",
                (
                    f"'{fn.name}' can mint without comparing against a maximum supply. "
                    "A compromised or careless minter key, or any path that reaches this "
                    "function, can inflate supply without bound and drain every market "
                    "that prices the token."
                ),
                (
                    "Enforce a hard cap inside the mint path, e.g. "
                    "require(totalSupply() + amount <= MAX_SUPPLY), with MAX_SUPPLY set "
                    "as an immutable constant."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 3. reentrancy
# ---------------------------------------------------------------------------

_EXTERNAL_CALL = re.compile(
    r"\.(?:call|send|transfer|transferFrom|safeTransfer|safeTransferFrom)\s*(?:\{[^}]*\})?\s*\("
)


def _state_assignment_positions(contract: Contract, fn: Function) -> list[int]:
    positions: list[int] = []
    for var in contract.state_vars:
        pattern = re.compile(
            rf"\b{re.escape(var)}\b\s*(?:\[[^\]]*\])?\s*(?:\+=|-=|\*=|/=|=(?!=))"
        )
        positions.extend(m.start() for m in pattern.finditer(fn.body))
    return sorted(positions)


def detect_reentrancy(contract: Contract) -> list[Finding]:
    """External call before a state update, with no reentrancy guard.

    Follows the checks-effects-interactions rule: if a function makes an
    external call (low-level call, ether transfer, or token transfer) and
    only afterwards writes state, a malicious receiver can re-enter while
    the stale state still authorises another payout.
    """
    findings: list[Finding] = []
    for fn in contract.functions:
        if fn.is_constructor:
            continue
        if any(mod.lower() == "nonreentrant" for mod in fn.modifiers):
            continue
        call_match = _EXTERNAL_CALL.search(fn.body)
        if not call_match:
            continue
        assignments = _state_assignment_positions(contract, fn)
        late = [pos for pos in assignments if pos > call_match.start()]
        if not late:
            continue
        findings.append(
            _finding(
                "reentrancy",
                "critical",
                contract,
                fn,
                fn.line_at(call_match.start()),
                f"External call before state update in '{fn.name}'",
                (
                    f"'{fn.name}' performs an external call and only then updates "
                    "state, with no nonReentrant guard. A receiver contract can "
                    "re-enter the function during the call, while the pre-call state "
                    "still shows a balance to withdraw, and repeat the payout until "
                    "the contract is drained."
                ),
                (
                    "Apply checks-effects-interactions: write all state (zero the "
                    "balance, mark the claim) before the external call, and add a "
                    "nonReentrant guard as defence in depth."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 4. signature-replay
# ---------------------------------------------------------------------------

_REPLAY_GUARDS = (
    re.compile(r"\bnonce", re.IGNORECASE),
    re.compile(r"\bdeadline\b", re.IGNORECASE),
    re.compile(r"DOMAIN_SEPARATOR"),
    re.compile(r"domainSeparator"),
    re.compile(r"_domainSeparator"),
    re.compile(r"block\.chainid"),
    re.compile(r"\bchainid\b", re.IGNORECASE),
)


def detect_signature_replay(contract: Contract) -> list[Finding]:
    """ecrecover verification with no nonce, deadline, or domain binding."""
    findings: list[Finding] = []
    for fn in contract.functions:
        match = re.search(r"\becrecover\s*\(", fn.body)
        if not match:
            continue
        if any(pattern.search(fn.body) for pattern in _REPLAY_GUARDS):
            continue
        findings.append(
            _finding(
                "signature-replay",
                "high",
                contract,
                fn,
                fn.line_at(match.start()),
                f"Signature check in '{fn.name}' is replayable",
                (
                    f"'{fn.name}' verifies a signature with ecrecover but binds it to "
                    "no nonce, deadline, or EIP-712 domain separator. A signature "
                    "captured once can be replayed — repeatedly, on other chains, or "
                    "against other deployments — to claim the authorised value again."
                ),
                (
                    "Hash an EIP-712 struct that includes a per-account nonce and a "
                    "deadline, verify against a domain separator bound to chain id and "
                    "contract address, and increment the nonce on use."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 5. unchecked-call
# ---------------------------------------------------------------------------

_LOW_LEVEL_CALL = re.compile(r"\.(call|delegatecall|send)\s*(?:\{[^}]*\})?\s*\(")


def _call_is_checked(fn: Function, match: re.Match) -> bool:
    body = fn.body
    stmt_start = max(body.rfind(";", 0, match.start()), body.rfind("{", 0, match.start()), body.rfind("}", 0, match.start())) + 1
    stmt_end = body.find(";", match.end())
    if stmt_end == -1:
        stmt_end = len(body)
    statement = body[stmt_start:stmt_end]
    if "require" in statement or re.search(r"\bif\s*\(", statement):
        return True
    assign = re.search(r"\(?\s*bool\s+([A-Za-z_][A-Za-z0-9_]*)", statement)
    if not assign:
        assign = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)", statement)
    if not assign:
        return False
    var = assign.group(1)
    rest = body[stmt_end:]
    return bool(
        re.search(rf"require\s*\(\s*{var}\b", rest)
        or re.search(rf"\bif\s*\(\s*!?\s*{var}\b", rest)
        or re.search(rf"\bif\s*\(\s*{var}\s*==\s*false", rest)
    )


def detect_unchecked_call(contract: Contract) -> list[Finding]:
    """Low-level calls whose success flag is never checked."""
    findings: list[Finding] = []
    for fn in contract.functions:
        for match in _LOW_LEVEL_CALL.finditer(fn.body):
            if _call_is_checked(fn, match):
                continue
            findings.append(
                _finding(
                    "unchecked-call",
                    "medium",
                    contract,
                    fn,
                    fn.line_at(match.start()),
                    f"Unchecked low-level {match.group(1)} in '{fn.name}'",
                    (
                        f"'{fn.name}' ignores the success flag of a low-level "
                        f".{match.group(1)} call. If the call fails, execution continues as if value "
                        "moved, desynchronising accounting from actual balances and "
                        "letting later withdrawals pay out against phantom credits."
                    ),
                    (
                        "Capture the boolean result and require it: "
                        "(bool ok, ) = target.call{value: amount}(\"\"); "
                        "require(ok, \"call failed\"); — or use a checked transfer helper."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 6. proxy-init
# ---------------------------------------------------------------------------

_INITIALIZE_NAME = re.compile(r"^(re)?initialize", re.IGNORECASE)


def detect_proxy_init(contract: Contract) -> list[Finding]:
    """Upgradeable contracts whose initialisation can be hijacked.

    Two checks: an initialize/reinitialize function without the matching
    OpenZeppelin initializer modifier can be called again by anyone; and an
    upgradeable contract whose constructor never calls
    ``_disableInitializers()`` leaves the implementation itself initialisable.
    """
    findings: list[Finding] = []
    initializers = [
        fn
        for fn in contract.functions
        if not fn.is_constructor and _INITIALIZE_NAME.search(fn.name)
    ]
    for fn in initializers:
        mods = {mod.lower() for mod in fn.modifiers}
        if "initializer" in mods or "reinitializer" in mods:
            continue
        findings.append(
            _finding(
                "proxy-init",
                "critical",
                contract,
                fn,
                fn.line,
                f"Initialiser '{fn.name}' has no initializer guard",
                (
                    f"'{fn.name}' sets up privileged state but carries no initializer "
                    "or reinitializer modifier. Anyone can call it again after "
                    "deployment, overwrite the owner or roles, and take over the "
                    "contract and its funds."
                ),
                (
                    "Add the initializer (or reinitializer(n)) modifier so the "
                    "function can run exactly once, and validate the caller if "
                    "reinitialisation is ever intended."
                ),
            )
        )
    if initializers:
        constructor = next((fn for fn in contract.functions if fn.is_constructor), None)
        if constructor is None or "_disableInitializers" not in constructor.body:
            line = constructor.line if constructor else contract.line
            findings.append(
                _finding(
                    "proxy-init",
                    "critical",
                    contract,
                    constructor,
                    line,
                    "Implementation can be initialised directly",
                    (
                        "This contract is upgradeable (it exposes an initialiser) but "
                        "its constructor never calls _disableInitializers(). An "
                        "attacker can initialise the bare implementation, become its "
                        "owner, and use delegatecall-based upgrade paths against it."
                    ),
                    (
                        "Call _disableInitializers() in the implementation constructor "
                        "so only the proxy's storage context can ever be initialised."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 7. spot-price-oracle
# ---------------------------------------------------------------------------

_SPOT_PRICE = re.compile(r"\b(getReserves|slot0)\s*\(")
_ORACLE_SAFE = (
    re.compile(r"AggregatorV3"),
    re.compile(r"latestRoundData"),
    re.compile(r"\bconsult\s*\("),
    re.compile(r"\bobserve\s*\("),
    re.compile(r"TWAP", re.IGNORECASE),
    re.compile(r"chainlink", re.IGNORECASE),
)


def detect_spot_price_oracle(contract: Contract) -> list[Finding]:
    """Pricing read straight from pool spot reserves."""
    if any(pattern.search(contract.text) for pattern in _ORACLE_SAFE):
        return []
    findings: list[Finding] = []
    for fn in contract.functions:
        match = _SPOT_PRICE.search(fn.body)
        if not match:
            continue
        findings.append(
            _finding(
                "spot-price-oracle",
                "high",
                contract,
                fn,
                fn.line_at(match.start()),
                f"Spot pool price used as oracle in '{fn.name}'",
                (
                    f"'{fn.name}' derives a price from {match.group(1)}() — the "
                    "pool's instantaneous reserves — and the contract references no "
                    "TWAP or Chainlink feed. A flash-loaned swap can move that price "
                    "arbitrarily within one transaction, so borrowing, liquidation, "
                    "or minting against it can be forced at attacker-chosen prices."
                ),
                (
                    "Price from a manipulation-resistant source: a Chainlink feed "
                    "(with staleness checks) or a sufficiently long TWAP, never from "
                    "raw reserves or slot0 in the same transaction as a value transfer."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 8. share-inflation
# ---------------------------------------------------------------------------

_BALANCE_OF_THIS = re.compile(r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)")
_SHARE_CONTEXT = re.compile(r"(share|totalSupply|totalAssets|deposit)", re.IGNORECASE)


def detect_share_inflation(contract: Contract) -> list[Finding]:
    """Share pricing from the live token balance (donation attack surface)."""
    findings: list[Finding] = []
    for fn in contract.functions:
        match = _BALANCE_OF_THIS.search(fn.body)
        if not match:
            continue
        if "deposit" not in fn.name.lower() and "mint" not in fn.name.lower():
            continue
        if not _SHARE_CONTEXT.search(fn.body):
            continue
        findings.append(
            _finding(
                "share-inflation",
                "high",
                contract,
                fn,
                fn.line_at(match.start()),
                f"Share price derived from live balance in '{fn.name}'",
                (
                    f"'{fn.name}' prices shares from token.balanceOf(address(this)). "
                    "Anyone can inflate that balance with a direct transfer "
                    "(donation) without minting shares, skewing the exchange rate: "
                    "the classic first-depositor attack lets an attacker donate, "
                    "watch the next victim's deposit round to zero shares, and "
                    "redeem the victim's funds."
                ),
                (
                    "Track assets in internal accounting updated only by deposit and "
                    "withdraw, price shares from that figure, and add virtual-share "
                    "offset or dead-share protection for the first deposit."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 9. tx-origin-auth
# ---------------------------------------------------------------------------

_TX_ORIGIN_AUTH = re.compile(r"tx\.origin\s*(==|!=)|(==|!=)\s*tx\.origin")


def detect_tx_origin_auth(contract: Contract) -> list[Finding]:
    """Authorisation decisions based on tx.origin."""
    findings: list[Finding] = []
    for fn in contract.functions:
        match = _TX_ORIGIN_AUTH.search(fn.body)
        if not match:
            continue
        findings.append(
            _finding(
                "tx-origin-auth",
                "high",
                contract,
                fn,
                fn.line_at(match.start()),
                f"tx.origin used for authorisation in '{fn.name}'",
                (
                    f"'{fn.name}' authorises the caller by comparing tx.origin. "
                    "tx.origin is the externally owned account that started the "
                    "transaction, so any contract the victim is tricked into calling "
                    "can relay the call and pass the check — a phishing contract "
                    "drains whatever this function protects."
                ),
                "Authorise on msg.sender, never tx.origin.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 10. dangerous-delegatecall
# ---------------------------------------------------------------------------

_DELEGATECALL = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*delegatecall\s*\(")


def detect_dangerous_delegatecall(contract: Contract) -> list[Finding]:
    """delegatecall into an address the caller controls."""
    findings: list[Finding] = []
    for fn in contract.functions:
        params = set(fn.param_names())
        if not params:
            continue
        for match in _DELEGATECALL.finditer(fn.body):
            target = match.group(1)
            tainted = target in params or any(
                re.search(rf"\b{re.escape(target)}\s*=\s*{re.escape(param)}\b", fn.body)
                for param in params
            )
            if not tainted:
                continue
            findings.append(
                _finding(
                    "dangerous-delegatecall",
                    "critical",
                    contract,
                    fn,
                    fn.line_at(match.start()),
                    f"delegatecall to caller-controlled address in '{fn.name}'",
                    (
                        f"'{fn.name}' delegatecalls into '{target}', which the caller "
                        "supplies. delegatecall runs foreign code in this contract's "
                        "storage and balance context, so an attacker points it at a "
                        "contract that rewrites the owner slot or selfdestructs, "
                        "taking over or destroying everything held here."
                    ),
                    (
                        "Delegatecall only to immutable, deployment-time-fixed "
                        "implementation addresses, and never expose a general-purpose "
                        "delegatecall entry point."
                    ),
                )
            )
    return findings


DETECTORS = (
    detect_unprotected_mint,
    detect_unbounded_mint,
    detect_reentrancy,
    detect_signature_replay,
    detect_unchecked_call,
    detect_proxy_init,
    detect_spot_price_oracle,
    detect_share_inflation,
    detect_tx_origin_auth,
    detect_dangerous_delegatecall,
)

DETECTOR_IDS = (
    "unprotected-mint",
    "unbounded-mint",
    "reentrancy",
    "signature-replay",
    "unchecked-call",
    "proxy-init",
    "spot-price-oracle",
    "share-inflation",
    "tx-origin-auth",
    "dangerous-delegatecall",
)


def run_detectors(contracts: list[Contract]) -> list[Finding]:
    """Run every detector over parsed contracts."""
    findings: list[Finding] = []
    for contract in contracts:
        for detector in DETECTORS:
            findings.extend(detector(contract))
    return findings


def run_on_source(source: str, filename: str = "<source>") -> list[Finding]:
    """Parse Solidity source text and run every detector."""
    return run_detectors(parse_source(source, filename))


def run_on_file(path: str | Path) -> list[Finding]:
    """Parse a Solidity file and run every detector."""
    return run_detectors(parse_file(path))
