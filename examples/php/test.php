<?php

/**
 * Runs the shared test vectors against verify.php. Exits non-zero on failure.
 *
 *     php test.php
 */

declare(strict_types=1);

require __DIR__ . '/verify.php';

$path = __DIR__ . '/../../vectors/vectors.json';
$file = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);

$failures = 0;
foreach ($file['cases'] as $case) {
    $keys = array_map('parse_public_key', $case['public_keys']);

    $accepted = verify_webhook(
        $case['endpoint_id'],
        $case['webhook_id'],
        $case['webhook_timestamp'],
        base64_decode($case['body_base64'], true),
        $case['webhook_signature'],
        $keys,
        $case['now'],
    );

    if ($accepted !== $case['valid']) {
        $failures++;
        fwrite(STDERR, sprintf("FAIL %s: accepted=%s, want valid=%s\n", $case['name'], var_export($accepted, true), var_export($case['valid'], true)));
    }
}

printf("%d cases, %d failed\n", count($file['cases']), $failures);
exit($failures === 0 ? 0 : 1);
