<?php

/**
 * Verify StatusCake webhook signatures (Standard Webhooks v2a).
 *
 * Requires PHP 8.1+ with the sodium extension (bundled since PHP 7.2).
 * Copy this file into your project.
 */

declare(strict_types=1);

const TOLERANCE_SECONDS = 300;

/**
 * Decode a published key of the form "whpk_<base64>" into 32 raw bytes.
 */
function parse_public_key(string $value): string
{
    if (!str_starts_with($value, 'whpk_')) {
        throw new InvalidArgumentException('public key must start with whpk_');
    }

    $raw = strict_base64(substr($value, 5));
    if ($raw === null || strlen($raw) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
        throw new InvalidArgumentException('public key must be 32 bytes of standard base64');
    }

    return $raw;
}

/**
 * Return true if the webhook is authentic and recent.
 *
 * On false, respond with a 4xx. Do not tell the sender which check failed.
 *
 * @param $endpointId  The value StatusCake gave you for this endpoint. It is not sent with the request: use your stored copy, never a value from the request.
 * @param $webhookId   The webhook-id header value.
 * @param $timestamp   The webhook-timestamp header value.
 * @param $signature   The webhook-signature header value.
 * @param $body        The raw request body, exactly as received (file_get_contents('php://input')).
 * @param $keys        The public keys you trust, as returned by parse_public_key().
 * @param $now         The current Unix time. Pass time().
 */
function verify_webhook(
    string $endpointId,
    string $webhookId,
    string $timestamp,
    string $body,
    string $signature,
    array $keys,
    int $now,
): bool {
    if ($endpointId === '' || $webhookId === '' || $timestamp === '' || $signature === '') {
        return false;
    }

    // Only plain ASCII digits, and short enough to fit in an int.
    if (!ctype_digit($timestamp) || strlen($timestamp) > 18) {
        return false;
    }
    if (abs($now - (int) $timestamp) > TOLERANCE_SECONDS) {
        return false;
    }

    // Signed content: endpoint ID, webhook ID, timestamp and body joined with
    // full stops. The signature is over its SHA-256 digest (32 raw bytes).
    $content = $endpointId . '.' . $webhookId . '.' . $timestamp . '.' . $body;
    $digest = hash('sha256', $content, true);

    // The header holds one or more space-separated entries such as
    // "v2a,<base64>". Skip entries you do not understand, and accept if any v2a
    // entry verifies against any trusted key.
    foreach (explode(' ', $signature) as $entry) {
        if (!str_starts_with($entry, 'v2a,')) {
            continue;
        }
        $sig = strict_base64(substr($entry, 4));
        if ($sig === null || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
            continue;
        }
        foreach ($keys as $key) {
            if (sodium_crypto_sign_verify_detached($sig, $digest, $key)) {
                return true;
            }
        }
    }

    return false;
}

/**
 * Decode standard padded base64, rejecting non-canonical input.
 */
function strict_base64(string $value): ?string
{
    $raw = base64_decode($value, true);
    if ($raw === false || base64_encode($raw) !== $value) {
        return null;
    }
    return $raw;
}
