import logging
import uuid
from typing import List
from urllib.parse import urlparse

from unshortenit.unshortenit import UnshortenIt
from validators import url as is_valid_url

from constants.url_analysis_constants import (
    REDIRECT_KEYS,
    SHORTEN_SERVICES,
    RISK_LEVEL_MESSAGES,
    SUSPICIOUS_KEYWORDS,
)
from models.malicious_url import MaliciousURLModel
from models.malicious_url_report import MaliciousURLReport
from repositories.malicious_repository import MaliciousRepository
from utilities.domain_utils import (
    decode_punycode,
    detect_mixed_scripts,
    check_confusable_keywords,
)
from utilities.network_utils import get_redirection_url

logger = logging.getLogger(__name__)


class MaliciousService:
    def __init__(self):
        self.repo = MaliciousRepository()
        self.unshortener = UnshortenIt()

    def is_valid_url_strict(self, url: str) -> bool:
        """
        Performs enhanced validation of URL syntax.
        Ensures presence of scheme and netloc.
        """
        if  is_valid_url(url):
            return True
        parsed = urlparse(url)
        return bool(parsed.scheme in ["http", "https"] and parsed.netloc)

    async def get_url_report(self, url: str) -> MaliciousURLReport:
        try:
            logger.info(f"Analyzing URL: {url}")

            # Step 0: Check URL syntax
            if not self.is_valid_url_strict(url):
                logger.warning("Invalid or malformed URL format.")
                return self.build_report(
                    url=url,
                    unshorten_url=None,
                    risk_level="Low",
                    reasons=["[INFO] Invalid or malformed URL syntax"]
                )

            # Step 1: URL normalization (unshorten)
            unshorten_url = self.try_unshortening_url(url)

            # Step 2: Domain structure analysis
            domain = self.get_domain(unshorten_url)

            # Step 3: Database lookup
            url_in_db = await self.repo.get_by_url(unshorten_url)
            logger.info(f"url_in_db: {url_in_db}")
            if url_in_db:
                return self.build_report(
                    url=url,
                    unshorten_url=unshorten_url,
                    risk_level=url_in_db.risk,
                    reasons=url_in_db.reasons or ["[RISK] Found in malicious database"]
                )

            # Step 4: Redirection trace
            is_redirected, _ = get_redirection_url(unshorten_url)

            # Step 5: Risk classification
            risk_level, reasons = self.assess_risk(unshorten_url, domain, is_redirected)
            logger.info(f"Risk: {risk_level}, Reasons: {reasons}")

            # Save to database
            url_model = MaliciousURLModel(
                id=str(uuid.uuid4()),
                url=unshorten_url,
                risk=risk_level,
                reasons=reasons
            )
            await self.repo.insert(url_model)

            # Return final report
            return self.build_report(
                url=url,
                unshorten_url=unshorten_url,
                risk_level=risk_level,
                reasons=reasons
            )

        except Exception as e:
            logger.exception(f"URL analysis failed for {url}: {e}")
            return self.build_report(
                url=url,
                unshorten_url=None,
                risk_level="Low",
                reasons=[f"[ERROR] {str(e)}"]
            )

    def try_unshortening_url(self, url: str) -> str:
        logger.debug(f"Attempting to unshorten URL: {url}")
        try:
            return self.unshortener.unshorten(url)
        except Exception as e:
            logger.warning(f"Unshortening failed: {e}")
            return url

    def get_domain(self, unshorten_url: str) -> str:
        parsed_url = urlparse(unshorten_url)
        return decode_punycode(parsed_url.netloc) or parsed_url.netloc

    def assess_risk(self, url: str, domain: str, is_redirected: bool = False) -> tuple[str, List[str]]:
        logger.debug(f"Assessing risk for URL: {url}, Domain: {domain}, Redirected: {is_redirected}")
        reasons = []
        risk_level = "Low"

        if url.startswith("http://"):
            risk_level = "Medium"
            reasons.append("[RISK] Insecure protocol (HTTP)")

        if is_redirected:
            risk_level = "High"
            reasons.append("[RISK] Redirection detected")

        if any(short in domain for short in SHORTEN_SERVICES):
            risk_level = "High"
            reasons.append("[RISK] Shortener service domain detected")

        if any(key in url.lower() for key in REDIRECT_KEYS):
            risk_level = "High"
            reasons.append("[RISK] Redirection parameter in URL")

        if any(bad in url for bad in SUSPICIOUS_KEYWORDS):
            risk_level = "High"
            reasons.append("[RISK] Suspicious keyword or TLD in URL")

        if detect_mixed_scripts(domain):
            risk_level = "High"
            reasons.append("[RISK] Mixed character scripts in domain")

        if check_confusable_keywords(domain):
            risk_level = "High"
            reasons.append("[RISK] Confusable characters in domain")

        return risk_level, reasons

    def build_report(
        self,
        url: str,
        unshorten_url: str | None,
        risk_level: str,
        reasons: List[str]
    ) -> MaliciousURLReport:
        return MaliciousURLReport(
            original_url=url,
            unshorten_url=unshorten_url,
            risk_level=risk_level,
            reasons=reasons,
            analysis_steps=self.get_analysis_steps(),
            decision=RISK_LEVEL_MESSAGES.get(risk_level, "❓ No decision available.")
        )

    def get_analysis_steps(self) -> List[str]:
        return [
            "0. Check URL syntax",
            "1. URL normalization",
            "2. Domain structure analysis",
            "3. Database lookup",
            "4. Redirection trace",
            "5. Risk classification"
        ]
