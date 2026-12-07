<?php
declare(strict_types=1);

/**
 * MDRRMO Command Center - Acknowledge Incident API
 *
 * POST /api/incidents/acknowledge.php
 * Body (JSON): { "incident_id": 23 }
 *
 * Sets status = 'acknowledged' for an incident that is still 'reported'.
 * If it was already acknowledged (or further along), it is returned unchanged.
 */

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

function mdrrmoAcknowledgeResponse(int $statusCode, array $payload): never
{
    http_response_code($statusCode);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST, OPTIONS');
    mdrrmoAcknowledgeResponse(405, [
        'success' => false,
        'message' => 'Method not allowed. Use POST.'
    ]);
}

// Bearer-token check, enforced whenever INCIDENT_READ_TOKEN is set on Render.
$expectedToken = (string) getenv('INCIDENT_READ_TOKEN');

if ($expectedToken !== '') {
    $authHeader = $_SERVER['HTTP_AUTHORIZATION']
        ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
        ?? '';

    if ($authHeader === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strtolower((string) $name) === 'authorization') {
                $authHeader = (string) $value;
                break;
            }
        }
    }

    $provided = preg_match('/^Bearer\s+(.+)$/i', trim($authHeader), $m) ? $m[1] : '';

    if (!hash_equals($expectedToken, $provided)) {
        mdrrmoAcknowledgeResponse(401, ['success' => false, 'message' => 'Unauthorized.']);
    }
}

try {
    $body = json_decode((string) file_get_contents('php://input'), true);
    $incidentId = is_array($body) ? filter_var($body['incident_id'] ?? null, FILTER_VALIDATE_INT) : false;

    if ($incidentId === false || $incidentId === null || $incidentId < 1) {
        mdrrmoAcknowledgeResponse(422, [
            'success' => false,
            'message' => 'A valid incident_id is required.'
        ]);
    }

    require_once dirname(__DIR__, 3) . '/src/db_connection.php';

    if (!function_exists('getDatabaseConnection')) {
        throw new RuntimeException('getDatabaseConnection() is not defined.');
    }

    $pdo = getDatabaseConnection();

    $columns = 'incident_id, emergency_type, description, persons_affected,
                latitude, longitude, gps_accuracy, status, reported_at';

    $update = $pdo->prepare("
        UPDATE public.emergency_incidents
           SET status = 'acknowledged',
               updated_at = CURRENT_TIMESTAMP
         WHERE incident_id = :id
           AND LOWER(status) IN ('reported', 'new')
        RETURNING $columns
    ");
    $update->bindValue(':id', $incidentId, PDO::PARAM_INT);
    $update->execute();
    $incident = $update->fetch(PDO::FETCH_ASSOC);

    if (!$incident) {
        // Not updated: either it does not exist or it is already past 'reported'.
        $select = $pdo->prepare("SELECT $columns FROM public.emergency_incidents WHERE incident_id = :id");
        $select->bindValue(':id', $incidentId, PDO::PARAM_INT);
        $select->execute();
        $incident = $select->fetch(PDO::FETCH_ASSOC);
    }

    if (!$incident) {
        mdrrmoAcknowledgeResponse(404, ['success' => false, 'message' => 'Incident not found.']);
    }

    $incident['incident_id'] = (int) $incident['incident_id'];

    mdrrmoAcknowledgeResponse(200, [
        'success' => true,
        'message' => 'Incident acknowledged.',
        'incident' => $incident
    ]);
} catch (Throwable $e) {
    error_log('MDRRMO acknowledge incident API error: ' . $e->getMessage());

    mdrrmoAcknowledgeResponse(500, [
        'success' => false,
        'message' => 'Unable to acknowledge the incident. Check the Render server logs.'
    ]);
}
