<?php
// ACCESO: los usuarios pueden consultar la lista y el admin también modificarla.
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

if (!isset($_SESSION['user_id'])) {
    http_response_code(403);
    exit('Debes iniciar sesión para ver esta lista.');
}

$isAdmin = ($_SESSION['user_role'] ?? '') === 'admin';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$isAdmin) {
    http_response_code(403);
    exit('Solo el administrador puede modificar esta lista.');
}

$csrfToken = $_SESSION['csrf_token'] ?? '';
if (!is_string($csrfToken) || $csrfToken === '') {
    http_response_code(403);
    exit('La sesión no tiene un token válido. Vuelve a iniciar sesión.');
}

// CONEXIÓN: abrir la base de datos.
require_once __DIR__ . '/../controlador/conexionbd.php';

try {
    $con = connection();
} catch (mysqli_sql_exception $exception) {
    error_log($exception->getMessage());
    http_response_code(500);
    exit('No se pudo conectar con la base de datos de Kamazoths.');
}

$escape = static fn(string $value): string => htmlspecialchars(
    $value,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);
$error = '';
$notice = is_string($_SESSION['blacklist_notice'] ?? null)
    ? $_SESSION['blacklist_notice']
    : '';
unset($_SESSION['blacklist_notice']);
$entryValues = [
    'Hora_de_entrada' => '',
    'Hora_de_salida' => '',
    'CURP' => '',
    'Nombre' => '',
    'Apellido' => '',
    'Fecha' => '',
];
$updateHasError = false;

// ACCIONES: agregar, editar o borrar un visitante.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submittedToken = $_POST['csrf_token'] ?? '';
    $action = $_POST['action'] ?? '';

    if (!is_string($submittedToken) || !hash_equals($csrfToken, $submittedToken)) {
        $error = 'La solicitud venció. Recarga la página e inténtalo de nuevo.';
    } elseif (!is_string($action)) {
        $error = 'La acción solicitada no es válida.';
    } elseif ($action === 'delete') {
        $visitorId = filter_var($_POST['visitor_id'] ?? null, FILTER_VALIDATE_INT);

        if ($visitorId === false || $visitorId === null || $visitorId < 1) {
            $error = 'El visitante seleccionado no es válido.';
        } else {
            try {
                $statement = $con->prepare(
                    'DELETE FROM lista_negra WHERE Numero_Visitante = ?'
                );
                $statement->bind_param('i', $visitorId);
                $statement->execute();

                if ($statement->affected_rows > 0) {
                    $_SESSION['blacklist_notice'] = 'El visitante se eliminó de la lista.';
                    header('Location: ' . $_SERVER['PHP_SELF']);
                    exit;
                }
                $error = 'No se encontró ese visitante en la lista.';
            } catch (mysqli_sql_exception $exception) {
                error_log($exception->getMessage());
                $error = 'No se pudo eliminar al visitante.';
            }
        }
    } elseif ($action === 'create' || $action === 'update') {
        foreach ($entryValues as $field => $value) {
            $postedValue = $_POST[$field] ?? '';
            $entryValues[$field] = is_string($postedValue) ? trim($postedValue) : '';
        }
        $entryValues['CURP'] = strtoupper($entryValues['CURP']);
        $visitorId = filter_var($_POST['visitor_id'] ?? null, FILTER_VALIDATE_INT);
        $entryTimeIsValid = preg_match(
            '/^(?:[01]\d|2[0-3]):[0-5]\d$/',
            $entryValues['Hora_de_entrada']
        ) === 1;
        $exitTimeIsValid = $entryValues['Hora_de_salida'] === ''
            || preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $entryValues['Hora_de_salida']) === 1;
        $dateValue = DateTimeImmutable::createFromFormat('!Y-m-d', $entryValues['Fecha']);
        $dateIsValid = $dateValue !== false
            && $dateValue->format('Y-m-d') === $entryValues['Fecha'];

        if ($action === 'update' && ($visitorId === false || $visitorId === null || $visitorId < 1)) {
            $error = 'El visitante seleccionado no es válido.';
            $updateHasError = true;
        } elseif (!$entryTimeIsValid || !$exitTimeIsValid) {
            $error = 'Escribe horas válidas para la entrada y la salida.';
            $updateHasError = $action === 'update';
        } elseif (
            $entryValues['CURP'] === ''
            || strlen($entryValues['CURP']) > 18
            || $entryValues['Nombre'] === ''
            || strlen($entryValues['Nombre']) > 100
            || $entryValues['Apellido'] === ''
            || strlen($entryValues['Apellido']) > 100
            || !$dateIsValid
        ) {
            $error = 'Revisa la CURP, el nombre, el apellido y la fecha.';
            $updateHasError = $action === 'update';
        } else {
            $exitTime = $entryValues['Hora_de_salida'] === ''
                ? null
                : $entryValues['Hora_de_salida'];
            $entryTime = $entryValues['Hora_de_entrada'];
            $curp = $entryValues['CURP'];
            $visitorName = $entryValues['Nombre'];
            $visitorSurname = $entryValues['Apellido'];
            $visitDate = $entryValues['Fecha'];

            try {
                if ($action === 'create') {
                    $statement = $con->prepare(
                        'INSERT INTO lista_negra
                        (Hora_de_entrada, Hora_de_salida, CURP, Nombre, Apellido, Fecha)
                        VALUES (?, ?, ?, ?, ?, ?)'
                    );
                    $statement->bind_param(
                        'ssssss',
                        $entryTime,
                        $exitTime,
                        $curp,
                        $visitorName,
                        $visitorSurname,
                        $visitDate
                    );
                    $statement->execute();
                    $_SESSION['blacklist_notice'] = 'El visitante se agregó a la lista.';
                } else {
                    $statement = $con->prepare(
                        'UPDATE lista_negra SET
                            Hora_de_entrada = ?,
                            Hora_de_salida = ?,
                            CURP = ?,
                            Nombre = ?,
                            Apellido = ?,
                            Fecha = ?
                        WHERE Numero_Visitante = ?'
                    );
                    $statement->bind_param(
                        'ssssssi',
                        $entryTime,
                        $exitTime,
                        $curp,
                        $visitorName,
                        $visitorSurname,
                        $visitDate,
                        $visitorId
                    );
                    $statement->execute();
                    $_SESSION['blacklist_notice'] = 'Los datos del visitante se actualizaron.';
                }

                header('Location: ' . $_SERVER['PHP_SELF']);
                exit;
            } catch (mysqli_sql_exception $exception) {
                error_log($exception->getMessage());
                $error = 'No se pudo guardar el registro del visitante.';
                $updateHasError = $action === 'update';
            }
        }
    } else {
        $error = 'La acción solicitada no es válida.';
    }
}

// CARGAR: leer los visitantes para mostrar la tabla.
$editingId = $isAdmin ? filter_var($_GET['edit'] ?? null, FILTER_VALIDATE_INT) : null;
if ($editingId === false || $editingId === null || $editingId < 1) {
    $editingId = null;
}

try {
    $result = $con->query(
        'SELECT Numero_Visitante, Hora_de_entrada, Hora_de_salida, CURP, Nombre, Apellido, Fecha
        FROM lista_negra ORDER BY Numero_Visitante DESC'
    );
    $visitors = $result->fetch_all(MYSQLI_ASSOC);
} catch (mysqli_sql_exception $exception) {
    error_log($exception->getMessage());
    http_response_code(500);
    exit('No se pudo cargar la lista de visitantes.');
}

$editingVisitorFound = $editingId === null;
foreach ($visitors as $visitor) {
    if ((int) $visitor['Numero_Visitante'] === $editingId) {
        $editingVisitorFound = true;
        break;
    }
}
if (!$editingVisitorFound) {
    $error = 'No se encontró el visitante que quieres editar.';
    $editingId = null;
}
?>

<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Lista negra | Kamazoths</title>
    <style>
        :root {
            --color-primary: #400080;
            --color-secondary: #7f85f5;
            --color-success: #008040;
            --color-warning: #800000;
            --color-error: #800040;
            --color-black: #000000;
            --color-gray-1: #404040;
            --color-gray-2: #6f6f6f;
            --color-gray-3: #919191;
            --color-gray-4: #acacac;
            --color-gray-5: #c8c8c8;
            --color-white: #ffffff;
        }

        /* DISEÑO DE LA LISTA */
        body {
            min-height: 100vh;
            margin: 0;
            padding: 24px;
            color: var(--color-black);
            font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
            background: var(--color-secondary);
        }

        .page-card {
            width: min(100%, 1100px);
            margin: 0 auto;
            padding: 32px;
            border: 1px solid var(--color-gray-5);
            border-top: 5px solid var(--color-primary);
            border-radius: 16px;
            background: var(--color-white);
            box-shadow: 0 12px 36px rgb(20 20 20 / 10%);
        }

        .page-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            margin-bottom: 24px;
        }

        h1 {
            margin: 0 0 6px;
            font-size: 1.7rem;
            color: var(--color-black);
        }

        h2 {
            margin: 24px 0 12px;
            font-size: 1.25rem;
            color: var(--color-primary);
        }

        .subtitle {
            margin: 0;
            color: var(--color-gray-2);
        }

        .back-button {
            display: inline-block;
            flex-shrink: 0;
            padding: 10px 14px;
            border-radius: 8px;
            background: var(--color-primary);
            color: var(--color-white);
            font-weight: 700;
            text-decoration: none;
        }

        .back-button:hover {
            background: #310062;
            color: var(--color-white);
        }

        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            background: var(--color-white);
        }

        th,
        td {
            padding: 12px;
            border-bottom: 1px solid var(--color-gray-5);
            vertical-align: middle;
        }

        th {
            background: var(--color-white);
            color: var(--color-black);
        }

        tbody tr {
            background: var(--color-white);
        }

        tbody tr:nth-child(even) {
            background: #f5f5f5;
        }

        tbody tr:hover {
            background: #f2f0ff;
        }

        .empty-row {
            color: var(--color-gray-2);
            text-align: center;
        }

        .message {
            margin: 12px 0;
            padding: 10px 12px;
            border-radius: 8px;
            background: #f8eaf1;
            color: var(--color-error);
        }

        .notice {
            background: #e8f4ed;
            color: var(--color-success);
        }

        summary {
            list-style: none;
            cursor: pointer;
        }

        summary::-webkit-details-marker {
            display: none;
        }

        .action-button {
            display: inline-block;
            padding: 9px 12px;
            border: 0;
            border-radius: 8px;
            background: var(--color-primary);
            color: var(--color-white);
            font: inherit;
            font-weight: 700;
            line-height: normal;
            text-decoration: none;
            cursor: pointer;
        }

        .action-button:hover {
            background: #310062;
            color: var(--color-white);
        }

        .add-panel {
            margin-bottom: 16px;
        }

        .entry-form {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            align-items: end;
            gap: 12px;
            margin: 12px 0;
            padding: 14px;
            border: 1px solid var(--color-gray-5);
            border-radius: 8px;
        }

        label {
            display: grid;
            gap: 5px;
            font-weight: 600;
        }

        input {
            width: 100%;
            min-width: 0;
            padding: 9px;
            border: 1px solid var(--color-gray-4);
            border-radius: 6px;
            font: inherit;
        }

        input:focus {
            outline: 3px solid rgb(127 133 245 / 35%);
            border-color: var(--color-primary);
        }

        input::placeholder {
            color: var(--color-gray-3);
        }

        button {
            padding: 9px 12px;
            border: 0;
            border-radius: 8px;
            background: var(--color-primary);
            color: var(--color-white);
            font: inherit;
            font-weight: 700;
            cursor: pointer;
        }

        button:hover {
            background: #310062;
        }

        .actions {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .action-link {
            color: var(--color-primary);
            font-weight: 600;
        }

        .action-link:hover {
            color: #310062;
        }

        .delete-confirm form {
            display: flex;
            gap: 8px;
            align-items: center;
            margin-top: 8px;
        }

        .cancel-link {
            color: var(--color-gray-2);
        }

        .action-button:focus-visible,
        button:focus-visible,
        a:focus-visible,
        summary:focus-visible {
            outline: 3px solid var(--color-secondary);
            outline-offset: 2px;
        }

        @media (max-width: 600px) {
            body {
                padding: 12px;
            }

            .page-card {
                padding: 20px;
            }

            .page-header {
                align-items: flex-start;
                flex-direction: column;
            }
        }
    </style>
</head>
<body>
<main class="page-card">
    <!-- VISTA: título, regreso y tabla de visitantes. -->
    <header class="page-header">
        <div>
            <h1>Visitantes en la lista negra</h1>
            <p class="subtitle">Registros de visitantes</p>
        </div>
        <a class="back-button" href="/vecinos/inicio%20de%20secion.php">Volver a Kamazoths</a>
    </header>
    <?php if ($error !== ''): ?>
        <p class="message" role="alert"><?= $escape($error) ?></p>
    <?php endif; ?>
    <?php if ($notice !== ''): ?>
        <p class="message notice" role="status"><?= $escape($notice) ?></p>
    <?php endif; ?>
    <!-- FORMULARIO: solo admin puede agregar visitantes. -->
    <?php if ($isAdmin): ?>
        <details class="add-panel">
            <summary class="action-button">Agregar visitante</summary>
            <form class="entry-form" method="post">
                <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
                <input type="hidden" name="action" value="create">
                <label>
                    Hora de entrada
                    <input type="time" name="Hora_de_entrada" value="<?= $escape($entryValues['Hora_de_entrada']) ?>" required>
                </label>
                <label>
                    Hora de salida
                    <input type="time" name="Hora_de_salida" value="<?= $escape($entryValues['Hora_de_salida']) ?>">
                </label>
                <label>
                    CURP
                    <input type="text" name="CURP" maxlength="18" value="<?= $escape($entryValues['CURP']) ?>" required>
                </label>
                <label>
                    Nombre
                    <input type="text" name="Nombre" maxlength="100" value="<?= $escape($entryValues['Nombre']) ?>" required>
                </label>
                <label>
                    Apellido
                    <input type="text" name="Apellido" maxlength="100" value="<?= $escape($entryValues['Apellido']) ?>" required>
                </label>
                <label>
                    Fecha
                    <input type="date" name="Fecha" value="<?= $escape($entryValues['Fecha']) ?>" required>
                </label>
                <button type="submit">Guardar visitante</button>
            </form>
        </details>
    <?php endif; ?>
    <!-- TABLA: mostrar y cambiar visitantes. -->
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Numero de visitante</th>
                    <th>Hora de entrada</th>
                    <th>Hora de salida</th>
                    <th>CURP</th>
                    <th>Nombre</th>
                    <th>Apellido</th>
                    <th>Fecha</th>
                    <?php if ($isAdmin): ?>
                        <th>Acciones</th>
                    <?php endif; ?>
                </tr>
            </thead>
            <tbody>
                <?php if ($visitors === []): ?>
                    <tr>
                        <td class="empty-row" colspan="<?= $isAdmin ? 8 : 7 ?>">Todavía no hay visitantes en esta lista.</td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($visitors as $row): ?>
                        <?php $visitorId = (int) $row['Numero_Visitante']; ?>
                        <tr>
                            <td><?= $visitorId ?></td>
                            <td><?= $escape(substr((string) ($row['Hora_de_entrada'] ?? ''), 0, 5)) ?></td>
                            <td><?= $escape(substr((string) ($row['Hora_de_salida'] ?? ''), 0, 5)) ?></td>
                            <td><?= $escape((string) ($row['CURP'] ?? '')) ?></td>
                            <td><?= $escape((string) ($row['Nombre'] ?? '')) ?></td>
                            <td><?= $escape((string) ($row['Apellido'] ?? '')) ?></td>
                            <td><?= $escape((string) ($row['Fecha'] ?? '')) ?></td>
                            <?php if ($isAdmin): ?>
                            <td>
                                <div class="actions">
                                    <a class="action-link" href="?edit=<?= $visitorId ?>">Editar</a>
                                    <details class="delete-confirm">
                                        <summary class="action-button">Eliminar</summary>
                                        <form method="post">
                                            <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
                                            <input type="hidden" name="action" value="delete">
                                            <input type="hidden" name="visitor_id" value="<?= $visitorId ?>">
                                            <button type="submit">Confirmar</button>
                                        </form>
                                    </details>
                                </div>
                            </td>
                            <?php endif; ?>
                        </tr>
                        <?php if ($isAdmin && $editingId === $visitorId): ?>
                            <?php $editValues = $updateHasError ? $entryValues : $row; ?>
                            <?php $editEntryTime = substr((string) ($editValues['Hora_de_entrada'] ?? ''), 0, 5); ?>
                            <?php $editExitTime = substr((string) ($editValues['Hora_de_salida'] ?? ''), 0, 5); ?>
                            <tr>
                                <td colspan="8">
                                    <form class="entry-form" method="post" action="?edit=<?= $visitorId ?>">
                                        <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
                                        <input type="hidden" name="action" value="update">
                                        <input type="hidden" name="visitor_id" value="<?= $visitorId ?>">
                                        <label>
                                            Hora de entrada
                                            <input type="time" name="Hora_de_entrada" value="<?= $escape($editEntryTime) ?>" required>
                                        </label>
                                        <label>
                                            Hora de salida
                                            <input type="time" name="Hora_de_salida" value="<?= $escape($editExitTime) ?>">
                                        </label>
                                        <label>
                                            CURP
                                            <input type="text" name="CURP" maxlength="18" value="<?= $escape((string) ($editValues['CURP'] ?? '')) ?>" required>
                                        </label>
                                        <label>
                                            Nombre
                                            <input type="text" name="Nombre" maxlength="100" value="<?= $escape((string) ($editValues['Nombre'] ?? '')) ?>" required>
                                        </label>
                                        <label>
                                            Apellido
                                            <input type="text" name="Apellido" maxlength="100" value="<?= $escape((string) ($editValues['Apellido'] ?? '')) ?>" required>
                                        </label>
                                        <label>
                                            Fecha
                                            <input type="date" name="Fecha" value="<?= $escape((string) ($editValues['Fecha'] ?? '')) ?>" required>
                                        </label>
                                        <button type="submit">Guardar cambios</button>
                                        <a class="cancel-link" href="tabla_negra.php">Cancelar</a>
                                    </form>
                                </td>
                            </tr>
                        <?php endif; ?>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</main>
</body>
</html>