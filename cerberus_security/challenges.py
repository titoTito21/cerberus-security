"""
Cerberus Protocol - Computational Challenges Module

Active defense against botnets and high-compute attackers:
- Proof-of-Work challenges (SHA-256 hash puzzles) for suspicious IPs
- Progressive difficulty based on threat level
- Challenge token system (pass challenge = get temporary allow token)
- Effective against botnets: each bot must waste CPU on challenges
- Scales difficulty with attacker's compute power

The idea: instead of just blocking, make attackers WORK for every request.
A botnet of 10,000 machines each solving a difficulty-20 challenge
wastes significant aggregate CPU while legitimate users solve difficulty-4.
"""

import hashlib
import hmac
import logging
import os
import secrets
import time
from typing import Dict, Optional, Tuple

logger = logging.getLogger('CerberusChallenge')


class ProofOfWork:
    """
    SHA-256 proof-of-work challenge system.

    How it works:
    1. Server issues a challenge (random nonce + difficulty)
    2. Client must find a value X such that SHA256(nonce + X) starts with N zero bits
    3. Higher difficulty = exponentially more work
    4. Server verifies in O(1) - client works in O(2^difficulty)

    Difficulty levels:
      4  = ~16 hashes (instant for humans, barely noticeable)
      12 = ~4096 hashes (~10ms on modern hardware)
      16 = ~65536 hashes (~100ms)
      20 = ~1M hashes (~1-2 seconds)
      24 = ~16M hashes (~15-30 seconds)
      28 = ~268M hashes (~3-5 minutes)
      32 = ~4B hashes (~1 hour)
    """

    def __init__(self, secret_key: Optional[str] = None,
                 config: Optional[Dict] = None):
        """
        Args:
            secret_key: HMAC key for token signing (auto-generated if not provided)
            config: Configuration overrides
        """
        self.secret_key = (secret_key or secrets.token_hex(32)).encode()
        config = config or {}

        # Difficulty per threat scenario
        self.difficulty_normal = config.get("difficulty_normal", 4)
        self.difficulty_suspicious = config.get("difficulty_suspicious", 16)
        self.difficulty_attacker = config.get("difficulty_attacker", 24)
        self.difficulty_botnet = config.get("difficulty_botnet", 28)

        # Token validity
        self.token_ttl = config.get("token_ttl", 300)  # 5 minutes

        # Active challenges: {challenge_id: {nonce, difficulty, ip, issued_at}}
        self._active_challenges: Dict[str, Dict] = {}
        self._challenge_ttl = config.get("challenge_ttl", 120)  # 2 min to solve

        # Allow tokens: {token: {ip, expires_at}}
        self._allow_tokens: Dict[str, Dict] = {}

        # Adaptive difficulty tracking
        # {ip: {solve_times: [float], avg_speed: float}}
        self._solve_history: Dict[str, Dict] = {}

        # Stats
        self.total_challenges_issued = 0
        self.total_challenges_solved = 0
        self.total_challenges_failed = 0

    def issue_challenge(self, ip: str, threat_level: int = 0) -> Dict:
        """
        Issue a proof-of-work challenge to an IP.

        Args:
            ip: Client IP
            threat_level: 0=normal, 1=suspicious, 2=attacker, 3=botnet

        Returns:
            Challenge dict to send to client:
            {
                "challenge_id": "...",
                "nonce": "...",
                "difficulty": N,
                "algorithm": "sha256",
                "instructions": "Find X where SHA256(nonce + X) has N leading zero bits"
            }
        """
        # Determine base difficulty
        if threat_level >= 3:
            difficulty = self.difficulty_botnet
        elif threat_level >= 2:
            difficulty = self.difficulty_attacker
        elif threat_level >= 1:
            difficulty = self.difficulty_suspicious
        else:
            difficulty = self.difficulty_normal

        # Adaptive: if this IP solves challenges fast, increase difficulty
        difficulty = self._adapt_difficulty(ip, difficulty)

        nonce = secrets.token_hex(16)
        challenge_id = secrets.token_hex(8)

        self._active_challenges[challenge_id] = {
            "nonce": nonce,
            "difficulty": difficulty,
            "ip": ip,
            "issued_at": time.time(),
        }

        self.total_challenges_issued += 1
        self._cleanup_expired()

        logger.info(
            f"[CHALLENGE] Issued to {ip}: difficulty={difficulty}, id={challenge_id}"
        )

        return {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "difficulty": difficulty,
            "algorithm": "sha256",
            "instructions": (
                f"Find value X (hex string) where "
                f"SHA256('{nonce}' + X) has {difficulty} leading zero bits"
            ),
        }

    def verify_solution(self, challenge_id: str, solution: str,
                        ip: str) -> Tuple[bool, Optional[str]]:
        """
        Verify a proof-of-work solution.

        Args:
            challenge_id: The challenge ID
            solution: The client's solution (hex string)
            ip: Client IP (must match challenge)

        Returns:
            (valid, allow_token) - If valid, returns a temporary allow token
        """
        challenge = self._active_challenges.get(challenge_id)
        if not challenge:
            self.total_challenges_failed += 1
            return False, None

        # Check IP match
        if challenge["ip"] != ip:
            logger.warning(
                f"[CHALLENGE] IP mismatch: challenge for {challenge['ip']}, "
                f"solution from {ip}"
            )
            self.total_challenges_failed += 1
            return False, None

        # Check expiry
        if time.time() - challenge["issued_at"] > self._challenge_ttl:
            del self._active_challenges[challenge_id]
            self.total_challenges_failed += 1
            return False, None

        # Verify hash
        nonce = challenge["nonce"]
        difficulty = challenge["difficulty"]
        hash_input = (nonce + solution).encode()
        hash_result = hashlib.sha256(hash_input).hexdigest()

        # Check leading zero bits
        hash_int = int(hash_result, 16)
        leading_zeros = 256 - hash_int.bit_length()

        if leading_zeros < difficulty:
            self.total_challenges_failed += 1
            return False, None

        # Valid solution
        del self._active_challenges[challenge_id]
        self.total_challenges_solved += 1

        # Track solve time for adaptive difficulty
        solve_time = time.time() - challenge["issued_at"]
        self._record_solve_time(ip, solve_time, difficulty)

        # Issue allow token
        token = self._issue_allow_token(ip)

        logger.info(
            f"[CHALLENGE] Solved by {ip}: difficulty={difficulty}, "
            f"time={solve_time:.2f}s"
        )

        return True, token

    def check_allow_token(self, token: str, ip: str) -> bool:
        """Check if a client has a valid allow token"""
        info = self._allow_tokens.get(token)
        if not info:
            return False
        if info["ip"] != ip:
            return False
        if time.time() > info["expires_at"]:
            del self._allow_tokens[token]
            return False
        return True

    def _issue_allow_token(self, ip: str) -> str:
        """Issue a temporary allow token after successful challenge"""
        token = secrets.token_hex(16)
        # Sign token with HMAC
        signature = hmac.new(
            self.secret_key, (token + ip).encode(), hashlib.sha256
        ).hexdigest()[:16]
        signed_token = f"{token}.{signature}"

        self._allow_tokens[signed_token] = {
            "ip": ip,
            "expires_at": time.time() + self.token_ttl,
        }

        return signed_token

    def _adapt_difficulty(self, ip: str, base_difficulty: int) -> int:
        """Increase difficulty if the IP solves challenges suspiciously fast"""
        history = self._solve_history.get(ip)
        if not history or not history["solve_times"]:
            return base_difficulty

        avg_speed = history["avg_speed"]

        # If solving faster than expected, they have more compute power
        # Expected time: ~2^(difficulty-20) seconds at normal speed
        if avg_speed < 0.5 and base_difficulty < 28:
            # Very fast solver - increase difficulty by 4 bits (16x harder)
            return min(base_difficulty + 4, 32)
        elif avg_speed < 2.0 and base_difficulty < 28:
            # Fast solver - increase by 2 bits (4x harder)
            return min(base_difficulty + 2, 32)

        return base_difficulty

    def _record_solve_time(self, ip: str, solve_time: float, difficulty: int):
        """Record how fast an IP solved a challenge"""
        if ip not in self._solve_history:
            self._solve_history[ip] = {
                "solve_times": [],
                "avg_speed": 0,
            }

        history = self._solve_history[ip]
        # Normalize time by difficulty for comparison
        normalized = solve_time / max(2 ** (difficulty - 16), 1)
        history["solve_times"].append(normalized)

        # Keep last 10
        history["solve_times"] = history["solve_times"][-10:]
        history["avg_speed"] = (
            sum(history["solve_times"]) / len(history["solve_times"])
        )

    def _cleanup_expired(self):
        """Remove expired challenges and tokens"""
        now = time.time()

        expired_challenges = [
            cid for cid, info in self._active_challenges.items()
            if now - info["issued_at"] > self._challenge_ttl
        ]
        for cid in expired_challenges:
            del self._active_challenges[cid]

        expired_tokens = [
            token for token, info in self._allow_tokens.items()
            if now > info["expires_at"]
        ]
        for token in expired_tokens:
            del self._allow_tokens[token]

    def get_stats(self) -> dict:
        return {
            "total_issued": self.total_challenges_issued,
            "total_solved": self.total_challenges_solved,
            "total_failed": self.total_challenges_failed,
            "active_challenges": len(self._active_challenges),
            "active_tokens": len(self._allow_tokens),
            "solve_rate": (
                f"{self.total_challenges_solved / max(self.total_challenges_issued, 1) * 100:.1f}%"
            ),
            "fast_solvers": {
                ip: {"avg_normalized_speed": f"{h['avg_speed']:.2f}s"}
                for ip, h in self._solve_history.items()
                if h["avg_speed"] < 2.0
            },
        }


def solve_challenge(nonce: str, difficulty: int) -> str:
    """
    Client-side challenge solver (reference implementation).

    Can be used in Python clients or ported to any language.

    Args:
        nonce: The challenge nonce from server
        difficulty: Number of leading zero bits required

    Returns:
        Solution hex string
    """
    counter = 0
    while True:
        solution = format(counter, 'x')
        hash_input = (nonce + solution).encode()
        hash_result = hashlib.sha256(hash_input).hexdigest()
        hash_int = int(hash_result, 16)
        leading_zeros = 256 - hash_int.bit_length()

        if leading_zeros >= difficulty:
            return solution
        counter += 1
