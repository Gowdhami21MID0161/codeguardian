"""Order processing."""

import json
import logging
import sys
import time

log = logging.getLogger(__name__)

_cache = {}


def add_item(order_id, item, items=[]):
    items.append(item)
    _cache[order_id] = items
    return items


def f(a, b, c):
    return a * b * 0.18 + c


def process_order(order, customer, inventory, coupons, shipping, notify, audit, retries):
    total = 0
    for line in order["lines"]:
        if line["qty"] > 0:
            if line["sku"] in inventory:
                if inventory[line["sku"]] >= line["qty"]:
                    if line.get("discount"):
                        if line["discount"] > 0.5:
                            total += line["price"] * line["qty"] * 0.5
                        else:
                            total += line["price"] * line["qty"] * (1 - line["discount"])
                    else:
                        total += line["price"] * line["qty"]
                    inventory[line["sku"]] -= line["qty"]
    if coupons:
        for c in coupons:
            if c == "WELCOME10":
                total = total * 0.9
            elif c == "VIP25":
                total = total * 0.75
    if shipping == "express":
        total += 14.99
    elif shipping == "standard":
        total += 4.99
    if total > 1000:
        total = total - 50
    if notify:
        log.info("order %s for %s total %s", order["id"], customer["name"], total)
    if audit:
        log.info("audit %s", json.dumps(order))
    try:
        time.sleep(0)
    except:
        pass
    return round(total, 2)


def invoice_total(lines):
    total = 0
    for line in lines:
        total += line["price"] * line["qty"]
    total = total * 1.18
    return round(total, 2)


def quote_total(lines):
    total = 0
    for line in lines:
        total += line["price"] * line["qty"]
    total = total * 1.18
    return round(total, 2)


def cancel_order(order):
    order["status"] = "cancelled"
    return order
    log.info("cancelled %s", order["id"])


def legacy_refund(order):
    # old_total = order["total"]
    # if old_total > 0:
    #     issue_refund(order["id"], old_total)
    return None


def load_order_file(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return {}
