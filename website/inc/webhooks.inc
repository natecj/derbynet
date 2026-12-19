<?php
// Generic webhook notifications.
//
// If a webhook URL is configured (Settings page, or directly via
// write_raceinfo('webhook-url', ...)), fire_webhook() posts a JSON payload to
// that URL whenever a notable event occurs.  The only event currently fired
// is 'heat-result', from write_heat_results() in write-heat-results.inc,
// covering both manually-entered and timer-reported results.
//
// This is intentionally generic (event name + free-form payload) so it can
// grow to cover other events (check-in, round changes, etc.) without
// changing its shape.
//
// Delivery is strictly best-effort: a webhook call must never slow down or
// fail the action that triggered it.  Failures are logged via PHP's
// error_log() and otherwise ignored.

require_once('inc/data.inc');

// Posts a JSON payload describing $event to the configured webhook URL, if
// any.  $payload should be a JSON-encodable associative array; it's wrapped
// with an event name and a timestamp.
//
// If a webhook secret is also configured, the request includes an
// X-DerbyNet-Signature header containing an HMAC-SHA256 signature of the
// request body, hex-encoded, so the receiver can verify the request
// actually came from this server.
function fire_webhook($event, $payload) {
  $url = read_raceinfo('webhook-url');
  if (empty($url)) {
    return;
  }

  $body = json_encode(array('event' => $event,
                            'timestamp' => gmdate('c'),
                            'data' => $payload));

  $headers = array('Content-Type: application/json');

  $secret = read_raceinfo('webhook-secret');
  if (!empty($secret)) {
    $headers[] = 'X-DerbyNet-Signature: sha256='.hash_hmac('sha256', $body, $secret);
  }

  if (!function_exists('curl_init')) {
    webhook_log("curl extension isn't available; can't send webhook for event '$event'");
    return;
  }

  $ch = curl_init($url);
  curl_setopt($ch, CURLOPT_POST, true);
  curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
  curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
  curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
  // Keep these short: a webhook receiver that's slow or unreachable must not
  // make heat results feel slow to enter.
  curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, 800);
  curl_setopt($ch, CURLOPT_TIMEOUT_MS, 1500);

  $result = @curl_exec($ch);
  if ($result === false) {
    webhook_log("POST to webhook URL failed for event '$event': ".curl_error($ch));
  } else {
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if ($code < 200 || $code >= 300) {
      webhook_log("POST to webhook URL for event '$event' returned HTTP $code");
    }
  }
  curl_close($ch);
}

function webhook_log($message) {
  error_log('[derbynet webhook] '.$message);
}
?>
