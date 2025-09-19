import json
import logging
from typing import Dict, Any, List
from presidio_analyzer import AnalyzerEngine

logger = logging.getLogger(__name__)


class PIIFilter:
    """Filter to detect and reject PII using Microsoft Presidio."""

    def __init__(self):
        self.analyzer = AnalyzerEngine()
        logger.info("PII filter initialized with Presidio analyzer")

    def analyze_text(self, text: str) -> List[Dict[str, Any]]:
        """Analyze text for PII entities."""
        results = self.analyzer.analyze(text=text, language='en')
        return [
            {
                'entity_type': result.entity_type,
                'start': result.start,
                'end': result.end,
                'confidence': result.score,
                'text': text[result.start:result.end]
            }
            for result in results
        ]

    def analyze_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze params dictionary for PII.

        Returns:
            Dict containing analysis results with 'has_pii' boolean and 'entities' list
        """
        if not params:
            return {'has_pii': False, 'entities': []}

        # Convert params to JSON string for analysis
        params_text = json.dumps(params, ensure_ascii=False)

        entities = self.analyze_text(params_text)

        logger.info(f"PII analysis found {len(entities)} entities in params")
        for entity in entities:
            logger.warning(f"PII detected: {entity['entity_type']} (confidence: {entity['confidence']:.2f})")

        return {
            'has_pii': len(entities) > 0,
            'entities': entities
        }

    def should_reject(self, params: Dict[str, Any], confidence_threshold: float = 0.8) -> bool:
        """
        Determine if params should be rejected due to PII.

        Args:
            params: The parameters to analyze
            confidence_threshold: Minimum confidence score to consider PII detection valid

        Returns:
            True if params should be rejected, False otherwise
        """
        analysis = self.analyze_params(params)

        if not analysis['has_pii']:
            return False

        # Define entity types that should be considered sensitive PII
        sensitive_entities = {
            'EMAIL_ADDRESS',
            'PHONE_NUMBER',
            'CREDIT_CARD',
            'CRYPTO',
            'IBAN_CODE',
            'IP_ADDRESS',
            'US_SSN',
            'US_BANK_NUMBER',
            'US_PASSPORT',
            'MEDICAL_LICENSE',
            'US_DRIVER_LICENSE'
        }

        # Check if any high-confidence sensitive PII entities were found
        high_confidence_sensitive_entities = [
            entity for entity in analysis['entities']
            if entity['confidence'] >= confidence_threshold
            and entity['entity_type'] in sensitive_entities
        ]

        should_reject = len(high_confidence_sensitive_entities) > 0

        if should_reject:
            rejected_types = {e['entity_type'] for e in high_confidence_sensitive_entities}
            logger.warning(f"Rejecting request due to {len(high_confidence_sensitive_entities)} sensitive PII entities: {rejected_types}")
        else:
            # Log what was ignored
            ignored_entities = [e for e in analysis['entities'] if e['entity_type'] not in sensitive_entities]
            if ignored_entities:
                ignored_types = {e['entity_type'] for e in ignored_entities}
                logger.info(f"Ignoring {len(ignored_entities)} non-sensitive entities: {ignored_types}")

        return should_reject


# Singleton instance
pii_filter = PIIFilter()