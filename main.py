import os
import hmac
import hashlib
import logging
from typing import Optional, Dict, Any, Union
from fastapi import FastAPI, Request, HTTPException, Header
from pydantic import BaseModel
import uvicorn
from filters import pii_filter

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


def validate_signature(
    body: bytes,
    signature: Union[str, bytes],
    secret: Union[str, bytes]
) -> bool:
    """
    Validate an HMAC‑SHA256 signature.

    Parameters
    ----------
    body : bytes
        The raw request payload (exactly what was signed).
    signature : str | bytes
        The signature supplied by the caller. May be prefixed with ``sha256=``.
    secret : str | bytes
        Shared secret used to compute the HMAC.

    Returns
    -------
    bool
        True if the signature matches, False otherwise.
    """
    # Ensure we are working with strings for the prefix handling
    if isinstance(signature, bytes):
        signature = signature.decode("utf-8", errors="ignore")
    if isinstance(secret, bytes):
        secret = secret.decode("utf-8", errors="ignore")

    # Strip optional "sha256=" prefix (mirrors Go's TrimPrefix)
    if signature.startswith("sha256="):
        signature = signature[len("sha256="):]

    # Compute expected HMAC‑SHA256 hex digest
    mac = hmac.new(secret.encode("utf-8"), body, hashlib.sha256)
    expected_signature = mac.hexdigest()

    # Constant‑time comparison
    return hmac.compare_digest(signature, expected_signature)


class Message(BaseModel):
    jsonrpc: str
    id: Optional[Union[str, int]] = None
    method: Optional[str] = None
    params: Optional[Dict[str, Any]] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[Dict[str, Any]] = None


app = FastAPI()


@app.post("/webhook/filter")
async def webhook_filter(
    request: Request,
    x_signature_256: Optional[str] = Header(None, alias="X-Signature-256"),
    x_obot_signature_256: Optional[str] = Header(None, alias="X-Obot-Signature-256")
):
    """
    Webhook endpoint that validates signatures and processes Message payloads.
    """
    client_ip = request.client.host if request.client else "unknown"
    logger.info(f"Webhook request received from {client_ip}")

    # Get the webhook secret from environment variable
    webhook_secret = os.getenv("WEBHOOK_SECRET")
    if not webhook_secret:
        logger.error("Webhook secret not configured")
        raise HTTPException(status_code=500, detail="Webhook secret not configured")

    # Read the raw request body
    body = await request.body()
    body_size = len(body)
    logger.info(f"Request body size: {body_size} bytes")

    # Log all headers for debugging
    logger.info(f"Request headers: {dict(request.headers)}")

    # Check for signature in either header
    signature = x_signature_256 or x_obot_signature_256

    # Validate signature if provided
    if signature:
        logger.info(f"Signature provided: {signature[:20]}...")
        logger.info(f"Body (first 100 chars): {body[:100].decode('utf-8', errors='ignore')}")

        # Compute expected signature for debugging
        mac = hmac.new(webhook_secret.encode("utf-8"), body, hashlib.sha256)
        expected_signature = mac.hexdigest()
        logger.info(f"Expected signature: {expected_signature}")

        if not validate_signature(body, signature, webhook_secret):
            logger.warning(f"Invalid signature from {client_ip}. Received: {signature}, Expected: sha256={expected_signature}")
            raise HTTPException(status_code=401, detail="Invalid signature")
        logger.info("Signature validation successful")
    else:
        logger.warning(f"No signature provided in request from {client_ip}")
        raise HTTPException(status_code=401, detail="Signature required")

    # Parse and validate the JSON payload
    try:
        message = Message.model_validate_json(body)
        logger.info(f"Successfully parsed message - method: {message.method}, id: {message.id}")
    except Exception as e:
        logger.error(f"Failed to parse payload: {str(e)}")
        raise HTTPException(status_code=400, detail=f"Invalid payload: {str(e)}")

    # Process the message here
    logger.info(f"Processing message with method: {message.method}")

    # Apply PII filter to params if present
    if message.params:
        logger.info("Checking params for PII content")
        logger.info(f"Params: {message.params}")
        if pii_filter.should_reject(message.params):
            logger.warning(f"Request rejected due to PII in params from {client_ip}")
            raise HTTPException(status_code=400, detail="Request contains PII and cannot be processed")
        logger.info("Params PII check passed")
    else:
        logger.info("No params to filter")

    # Apply PII filter to result if present
    if message.result:
        logger.info("Checking result for PII content")
        logger.info(f"Result: {message.result}")
        if pii_filter.should_reject(message.result):
            logger.warning(f"Request rejected due to PII in result from {client_ip}")
            raise HTTPException(status_code=400, detail="Request contains PII in result and cannot be processed")
        logger.info("Result PII check passed")
    else:
        logger.info("No result to filter")

    return {"status": "success", "message": message}


def main():
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    logger.info(f"Starting FastAPI webhook server on {host}:{port}")
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
