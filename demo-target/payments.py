"""Payment gateway integration and webhook handling."""

import hashlib
import hmac
import json
import urllib.request

import config
import db

def create_charge(order_id, amount, customer_email):
    payload = json.dumps({
        "order_id": order_id,
        "amount": amount,
        "currency": config.CURRENCY,
        "customer_email": customer_email,
        "callback_url": "https://tokokita.example/webhooks/payment",
    }).encode("utf-8")
    request = urllib.request.Request(
        config.PAYMENT_GATEWAY_URL + "/charges",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + config.PAYMENT_API_KEY,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.loads(response.read().decode("utf-8"))
        return {"url": body.get("payment_url", ""), "charge_id": body.get("id")}
    except Exception:
        # The order stays pending; the buyer can retry from the orders page.
        return {"url": f"/orders/{order_id}/pay", "charge_id": None}

def verify_webhook_signature(payload_bytes, provided_signature):
    expected = hmac.new(
        config.PAYMENT_WEBHOOK_SECRET.encode(),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, provided_signature or "")

def handle_event(event):
    event_type = event.get("type")
    order_id = event.get("data", {}).get("order_id")
    if order_id is None:
        return
    if db.get_order(int(order_id)) is None:
        return
    if event_type == "charge.succeeded":
        db.set_order_status(int(order_id), "paid")
    elif event_type == "charge.refunded":
        db.set_order_status(int(order_id), "refunded")
    elif event_type == "charge.failed":
        db.set_order_status(int(order_id), "pending")

