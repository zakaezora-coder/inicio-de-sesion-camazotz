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

// CONEXIÓN: abrir la base que guarda la lista blanca.
require_once __DIR__ . '/../controlador/conexion_lista_blanca.php';

try {
    $connection = connectionWhitelist();
} catch (PDOException $exception) {
    error_log('No se pudo conectar con la lista blanca: ' . $exception->getMessage());
    http_response_code(500);
    exit('No se pudo conectar con la base de datos de la lista blanca.');
}

$escape = static fn(string $value): string => htmlspecialchars(
    $value,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);
$csrfToken = $_SESSION['csrf_token'] ?? '';
$error = '';
$notice = is_string($_SESSION['whitelist_notice'] ?? null)
    ? $_SESSION['whitelist_notice']
    : '';
unset($_SESSION['whitelist_notice']);
$formValues = [
    'nombre' => '',
    'curp' => '',
    'hora_entrada' => '',
    'hora_salida' => '',
    'fecha' => '',
];
$editingId = $isAdmin ? filter_var($_GET['edit'] ?? null, FILTER_VALIDATE_INT) : null;
if ($editingId === false || $editingId === null || $editingId < 1) {
    $editingId = null;
}

// ACCIONES: agregar, editar o borrar visitantes.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submittedToken = $_POST['csrf_token'] ?? '';
    $action = $_POST['action'] ?? '';

    if (
        !is_string($csrfToken)
        || $csrfToken === ''
        || !is_string($submittedToken)
        || !hash_equals($csrfToken, $submittedToken)
    ) {
        $error = 'La solicitud venció. Recarga la página e inténtalo de nuevo.';
    } elseif (!is_string($action)) {
        $error = 'La acción solicitada no es válida.';
    } elseif ($action === 'delete') {
        $visitorId = filter_var($_POST['visitor_id'] ?? null, FILTER_VALIDATE_INT);

        if ($visitorId === false || $visitorId === null || $visitorId < 1) {
            $error = 'El visitante seleccionado no es válido.';
        } else {
            try {
                $statement = $connection->prepare(
                    'DELETE FROM `lista blanca` WHERE no_visitante = :id'
                );
                $statement->execute(['id' => $visitorId]);

                if ($statement->rowCount() > 0) {
                    $_SESSION['whitelist_notice'] = 'El visitante se eliminó de la lista blanca.';
                    header('Location: ' . $_SERVER['PHP_SELF']);
                    exit;
                }
                $error = 'No se encontró ese visitante en la lista blanca.';
            } catch (PDOException $exception) {
                error_log('No se pudo borrar un visitante de la lista blanca: ' . $exception->getMessage());
                $error = 'No se pudo eliminar al visitante.';
            }
        }
    } elseif ($action === 'create' || $action === 'update') {
        foreach ($formValues as $field => $value) {
            $postedValue = $_POST[$field] ?? '';
            $formValues[$field] = is_string($postedValue) ? trim($postedValue) : '';
        }

        $visitorId = filter_var($_POST['visitor_id'] ?? null, FILTER_VALIDATE_INT);
        $entryTimeIsValid = preg_match(
            '/^(?:[01]\d|2[0-3]):[0-5]\d$/',
            $formValues['hora_entrada']
        ) === 1;
        $exitTimeIsValid = preg_match(
            '/^(?:[01]\d|2[0-3]):[0-5]\d$/',
            $formValues['hora_salida']
        ) === 1;
        $dateIsValid = $formValues['fecha'] === '';
        if (!$dateIsValid) {
            $dateValue = DateTimeImmutable::createFromFormat('!Y-m-d', $formValues['fecha']);
            $dateIsValid = $dateValue !== false
                && $dateValue->format('Y-m-d') === $formValues['fecha'];
        }

        if ($action === 'update' && ($visitorId === false || $visitorId === null || $visitorId < 1)) {
            $error = 'El visitante seleccionado no es válido.';
        } elseif (
            $formValues['nombre'] === ''
            || strlen($formValues['nombre']) > 50
            || $formValues['curp'] === ''
            || strlen($formValues['curp']) > 40
            || !$entryTimeIsValid
            || !$exitTimeIsValid
            || !$dateIsValid
        ) {
            $error = 'Revisa el nombre, la CURP, las horas y la fecha.';
        } else {
            $date = $formValues['fecha'] === '' ? null : $formValues['fecha'];

            try {
                if ($action === 'create') {
                    $statement = $connection->prepare(
                        'INSERT INTO `lista blanca`
                            (nombre, curp, hora_entrada, hora_salida, fecha)
                         VALUES (:nombre, :curp, :hora_entrada, :hora_salida, :fecha)'
                    );
                    $statement->execute([
                        'nombre' => $formValues['nombre'],
                        'curp' => $formValues['curp'],
                        'hora_entrada' => $formValues['hora_entrada'],
                        'hora_salida' => $formValues['hora_salida'],
                        'fecha' => $date,
                    ]);
                    $_SESSION['whitelist_notice'] = 'El visitante se agregó a la lista blanca.';
                } else {
                    $statement = $connection->prepare(
                        'UPDATE `lista blanca`
                         SET nombre = :nombre, curp = :curp,
                             hora_entrada = :hora_entrada, hora_salida = :hora_salida,
                             fecha = :fecha
                         WHERE no_visitante = :id'
                    );
                    $statement->execute([
                        'nombre' => $formValues['nombre'],
                        'curp' => $formValues['curp'],
                        'hora_entrada' => $formValues['hora_entrada'],
                        'hora_salida' => $formValues['hora_salida'],
                        'fecha' => $date,
                        'id' => $visitorId,
                    ]);
                    $_SESSION['whitelist_notice'] = 'Los datos del visitante se actualizaron.';
                }

                header('Location: ' . $_SERVER['PHP_SELF']);
                exit;
            } catch (PDOException $exception) {
                error_log('No se pudo guardar un visitante en la lista blanca: ' . $exception->getMessage());
                $error = 'No se pudo guardar el visitante.';
                if ($action === 'update') {
                    $editingId = $visitorId;
                }
            }
        }
    } else {
        $error = 'La acción solicitada no es válida.';
    }
}

// CONSULTA: cargar los visitantes para mostrar la tabla.
try {
    $visitors = $connection->query(
        'SELECT no_visitante AS id, nombre, curp,
                hora_entrada, hora_salida, fecha
         FROM `lista blanca`
         ORDER BY nombre'
    )->fetchAll();
} catch (PDOException $exception) {
    error_log('No se pudo cargar la lista blanca: ' . $exception->getMessage());
    http_response_code(500);
    exit('No se pudo cargar la lista blanca.');
}

$editingVisitor = null;
if ($editingId !== null) {
    foreach ($visitors as $visitor) {
        if ((int) $visitor['id'] === $editingId) {
            $editingVisitor = $visitor;
            break;
        }
    }

    if ($editingVisitor === null) {
        $error = 'No se encontró el visitante que quieres editar.';
        $editingId = null;
    } elseif (($_POST['action'] ?? '') !== 'update' || $error === '') {
        $formValues = [
            'nombre' => (string) $editingVisitor['nombre'],
            'curp' => (string) $editingVisitor['curp'],
            'hora_entrada' => substr((string) $editingVisitor['hora_entrada'], 0, 5),
            'hora_salida' => substr((string) $editingVisitor['hora_salida'], 0, 5),
            'fecha' => (string) ($editingVisitor['fecha'] ?? ''),
        ];
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Lista blanca</title>
    <style>
        :root {
            color-scheme: light;
            --color-primary: #400080;
            --color-secondary: #7f85f5;
            --color-gray-2: #6f6f6f;
            --color-gray-3: #919191;
            --color-gray-4: #acacac;
            --color-gray-5: #c8c8c8;
            --color-white: #ffffff;
            font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
            color: #000;
            background: var(--color-white);
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            padding: 8px;
        }

        .message {
            margin: 8px 0;
            padding: 10px 12px;
            border-radius: 8px;
            background: #f8eaf1;
            color: #800040;
        }

        .notice {
            background: #e8f4ed;
            color: #008040;
        }

        summary {
            list-style: none;
            cursor: pointer;
        }

        summary::-webkit-details-marker {
            display: none;
        }

        .button {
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

        .button:hover {
            background: #310062;
            color: var(--color-white);
        }

        .add-panel {
            margin-bottom: 12px;
        }

        .visitor-form {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            align-items: end;
            gap: 10px;
            margin: 10px 0;
            padding: 12px;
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
            background: #fff;
            color: #000;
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

        .actions {
            display: flex;
            align-items: center;
            gap: 8px;
            white-space: nowrap;
        }

        .edit-link {
            color: var(--color-primary);
            font-weight: 600;
        }

        .confirm-form {
            margin-top: 8px;
        }

        .visitor-form .button {
            justify-self: start;
        }

        .button:focus-visible,
        a:focus-visible,
        summary:focus-visible {
            outline: 3px solid var(--color-secondary);
            outline-offset: 2px;
        }
    </style>
</head>
<body>
    <!-- FORMULARIO: solo admin puede agregar visitantes. -->
    <?php if ($error !== ''): ?>
        <p class="message" role="alert"><?= $escape($error) ?></p>
    <?php endif; ?>
    <?php if ($notice !== ''): ?>
        <p class="message notice" role="status"><?= $escape($notice) ?></p>
    <?php endif; ?>
    <?php if ($isAdmin): ?>
        <details class="add-panel" <?= ($_POST['action'] ?? '') === 'create' && $error !== '' ? 'open' : '' ?>>
            <summary class="button">Agregar visitante</summary>
            <form class="visitor-form" method="post">
                <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
                <input type="hidden" name="action" value="create">
                <label>
                    Nombre
                    <input type="text" name="nombre" maxlength="50" value="<?= $escape($formValues['nombre']) ?>" required>
                </label>
                <label>
                    CURP
                    <input type="text" name="curp" maxlength="40" value="<?= $escape($formValues['curp']) ?>" required>
                </label>
                <label>
                    Hora de entrada
                    <input type="time" name="hora_entrada" value="<?= $escape($formValues['hora_entrada']) ?>" required>
                </label>
                <label>
                    Hora de salida
                    <input type="time" name="hora_salida" value="<?= $escape($formValues['hora_salida']) ?>" required>
                </label>
                <label>
                    Fecha
                    <input type="date" name="fecha" value="<?= $escape($formValues['fecha']) ?>">
                </label>
                <button class="button" type="submit">Guardar visitante</button>
            </form>
        </details>
    <?php endif; ?>

    <!-- TABLA: mostrar y administrar visitantes. -->
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Nombre</th>
                    <th>CURP</th>
                    <th>Entrada</th>
                    <th>Salida</th>
                    <th>Fecha</th>
                    <?php if ($isAdmin): ?>
                        <th>Acciones</th>
                    <?php endif; ?>
                </tr>
            </thead>
            <tbody>
                <?php if ($visitors === []): ?>
                    <tr>
                        <td class="empty-row" colspan="<?= $isAdmin ? 7 : 6 ?>">No hay visitantes registrados en la lista blanca.</td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($visitors as $visitor): ?>
                        <?php $visitorId = (int) $visitor['id']; ?>
                        <tr>
                            <td><?= $visitorId ?></td>
                            <td><?= $escape((string) $visitor['nombre']) ?></td>
                            <td><?= $escape((string) $visitor['curp']) ?></td>
                            <td><?= $escape(substr((string) $visitor['hora_entrada'], 0, 5)) ?></td>
                            <td><?= $escape(substr((string) $visitor['hora_salida'], 0, 5)) ?></td>
                            <td><?= $escape((string) ($visitor['fecha'] ?? '—')) ?></td>
                            <?php if ($isAdmin): ?>
                            <td>
                                <div class="actions">
                                    <a class="edit-link" href="?edit=<?= $visitorId ?>">Editar</a>
                                    <details>
                                        <summary class="edit-link">Eliminar</summary>
                                        <form class="confirm-form" method="post">
                                            <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
                                            <input type="hidden" name="action" value="delete">
                                            <input type="hidden" name="visitor_id" value="<?= $visitorId ?>">
                                            <button class="button" type="submit">Confirmar</button>
                                        </form>
                                    </details>
                                </div>
                            </td>
                            <?php endif; ?>
                        </tr>
                        <?php if ($isAdmin && $editingId === $visitorId): ?>
                            <tr>
                                <td colspan="7">
                                    <form class="visitor-form" method="post" action="?edit=<?= $visitorId ?>">
                                        <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
                                        <input type="hidden" name="action" value="update">
                                        <input type="hidden" name="visitor_id" value="<?= $visitorId ?>">
                                        <label>
                                            Nombre
                                            <input type="text" name="nombre" maxlength="50" value="<?= $escape($formValues['nombre']) ?>" required>
                                        </label>
                                        <label>
                                            CURP
                                            <input type="text" name="curp" maxlength="40" value="<?= $escape($formValues['curp']) ?>" required>
                                        </label>
                                        <label>
                                            Hora de entrada
                                            <input type="time" name="hora_entrada" value="<?= $escape($formValues['hora_entrada']) ?>" required>
                                        </label>
                                        <label>
                                            Hora de salida
                                            <input type="time" name="hora_salida" value="<?= $escape($formValues['hora_salida']) ?>" required>
                                        </label>
                                        <label>
                                            Fecha
                                            <input type="date" name="fecha" value="<?= $escape($formValues['fecha']) ?>">
                                        </label>
                                        <button class="button" type="submit">Guardar cambios</button>
                                        <a class="edit-link" href="lista_blanca_panel.php">Cancelar</a>
                                    </form>
                                </td>
                            </tr>
                        <?php endif; ?>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</body>
</html>
