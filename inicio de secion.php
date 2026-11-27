<?php
declare(strict_types=1);

// INICIO: prepara la sesión.
ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$error = '';
$notice = is_string($_SESSION['flash_notice'] ?? null) ? $_SESSION['flash_notice'] : '';
unset($_SESSION['flash_notice']);
$email = '';
$mode = ($_GET['mode'] ?? 'login') === 'register' ? 'register' : 'login';
$loggedIn = isset($_SESSION['user_id']);
$isAdmin = $loggedIn && ($_SESSION['user_role'] ?? '') === 'admin';
$registrationComplete = !empty($_SESSION['registration_complete']);
// CÓDIGO: sirve para crear o iniciar sesión como admin.
$adminVerificationCode = '123456';

// CONEXIÓN: abre la base de datos de Kamazoths.
require __DIR__ . '/conexion.php';

// ACCIONES: revisa lo que envió cada formulario.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? 'login';
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (!is_string($submittedToken) || !hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $error = 'La solicitud venció. Actualiza la página e inténtalo de nuevo.';
    } elseif ($action === 'logout') {
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        $_SESSION['flash_notice'] = 'Se cerró la sesión.';
        header('Location: ' . $_SERVER['PHP_SELF']);
        exit;
    } elseif ($action === 'finish_registration') {
        if (!$registrationComplete) {
            $error = 'No hay un registro pendiente de confirmar.';
        } elseif ($isAdmin) {
            unset($_SESSION['registration_complete']);
            header('Location: ' . $_SERVER['PHP_SELF']);
            exit;
        } else {
            $_SESSION = [];
            session_regenerate_id(true);
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $_SESSION['flash_notice'] = 'Tu cuenta ya está lista. Ahora puedes iniciar sesión.';
            header('Location: ' . $_SERVER['PHP_SELF']);
            exit;
        }
    } elseif ($action === 'login') {
        require __DIR__ . '/procesar_inicio.php';
    } elseif ($action === 'register') {
        require __DIR__ . '/procesar_registro.php';
    } elseif ($action === 'update_user' || $action === 'delete_user') {
        require __DIR__ . '/administrar_usuarios.php';
    } else {
        $error = 'La opción solicitada no es válida.';
    }
}

// CUENTAS: solo el admin puede ver la tabla.
$users = [];
if ($isAdmin && $pdo !== null) {
    try {
        $users = $pdo->query(
            'SELECT id, nombre, correo, rol, fecha_registro FROM usuarios ORDER BY id DESC'
        )->fetchAll();
    } catch (PDOException $exception) {
        $error = 'No se pudo cargar la lista de cuentas.';
    }
}

$editUserId = filter_var($_GET['edit'] ?? null, FILTER_VALIDATE_INT);
$escape = static fn(string $value): string => htmlspecialchars(
    $value,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Kamazoths</title>
    <link rel="stylesheet" href="estilos.css?v=2026112609">
</head>
<body>
<main class="<?= $loggedIn ? 'wide' : '' ?>">
    <!-- VISTA: panel del usuario o formularios de acceso. -->
    <?php if ($loggedIn): ?>
        <header class="dashboard-header">
            <div>
                <?php if ($registrationComplete): ?>
                    <h1>¡Gracias por registrarte!</h1>
                    <p class="subtitle">Tu cuenta se creó correctamente.</p>
                <?php else: ?>
                    <h1>¡Bienvenido a Kamazoths!</h1>
                    <p class="subtitle">Sesión iniciada como <?= $escape((string) $_SESSION['user_email']) ?>.</p>
                <?php endif; ?>
            </div>
            <form method="post" class="dashboard-action">
                <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
                <input
                    type="hidden"
                    name="action"
                    value="<?= $registrationComplete ? 'finish_registration' : 'logout' ?>"
                >
                <button class="header-button" type="submit">
                    <?= $registrationComplete ? ($isAdmin ? 'Volver al panel' : 'Volver') : 'Cerrar sesión' ?>
                </button>
            </form>
        </header>

        <?php if ($isAdmin): ?>
            <!-- VISTA: cuentas registradas, solo para admin. -->
            <?php require __DIR__ . '/tabla_usuarios.php'; ?>
        <?php endif; ?>
        <section class="linked-table">
            <div class="linked-table-header">
                <h2>Lista blanca de visitantes</h2>
                <a
                    class="menu-button"
                    href="/Kamazoths/view/tabla_negra.php"
                >Abrir lista negra</a>
            </div>
            <iframe
                class="linked-table-frame"
                src="/Kamazoths/view/lista_blanca_panel.php?v=2026112610"
                title="Tabla de visitantes en lista blanca"
                sandbox="allow-same-origin allow-forms"
            ></iframe>
        </section>
    <?php else: ?>
        <?php if ($mode === 'register'): ?>
            <!-- REGISTRO: formulario para crear una cuenta. -->
            <h1>Crear cuenta</h1>
            <p class="subtitle">Regístrate como usuario o ingresa el código de administrador.</p>
            <form method="post">
                <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
                <input type="hidden" name="action" value="register">
                <label for="name">Nombre</label>
                <input
                    id="name"
                    name="name"
                    type="text"
                    maxlength="100"
                    autocomplete="name"
                    required
                >
                <label for="email">Correo electrónico</label>
                <input
                    id="email"
                    name="email"
                    type="email"
                    autocomplete="email"
                    value="<?= $escape($email) ?>"
                    required
                >
                <label for="password">Contraseña</label>
                <div class="password-field">
                    <input
                        id="password"
                        name="password"
                        type="password"
                        autocomplete="new-password"
                        minlength="3"
                        required
                    >
                    <button
                        type="button"
                        class="password-toggle"
                        data-password-toggle="password"
                        aria-pressed="false"
                    >Mostrar</button>
                </div>
                <label for="password_confirmation">Confirma tu contraseña</label>
                <div class="password-field">
                    <input
                        id="password_confirmation"
                        name="password_confirmation"
                        type="password"
                        autocomplete="new-password"
                        minlength="3"
                        required
                    >
                    <button
                        type="button"
                        class="password-toggle"
                        data-password-toggle="password_confirmation"
                        aria-pressed="false"
                    >Mostrar</button>
                </div>
                <label for="verification_code">Código de verificación (opcional)</label>
                <input
                    id="verification_code"
                    name="verification_code"
                    type="text"
                    inputmode="numeric"
                    autocomplete="off"
                    maxlength="64"
                >
                <button type="submit">Registrarme</button>
            </form>
            <p class="switch">¿Ya tienes una cuenta? <a href="?mode=login">Inicia sesión</a></p>
        <?php else: ?>
            <!-- INICIO DE SESIÓN: formulario para entrar. -->
            <h1>Kamazoths</h1>
            <p class="subtitle">Inicia sesión con tu correo y contraseña.</p>
            <form method="post">
                <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
                <input type="hidden" name="action" value="login">
                <label for="email">Correo electrónico</label>
                <input
                    id="email"
                    name="email"
                    type="email"
                    autocomplete="username"
                    value="<?= $escape($email) ?>"
                    required
                >
                <label for="password">Contraseña</label>
                <div class="password-field">
                    <input
                        id="password"
                        name="password"
                        type="password"
                        autocomplete="current-password"
                        required
                    >
                    <button
                        type="button"
                        class="password-toggle"
                        data-password-toggle="password"
                        aria-pressed="false"
                    >Mostrar</button>
                </div>
                <label for="verification_code">Código de verificación (opcional)</label>
                <input
                    id="verification_code"
                    name="verification_code"
                    type="text"
                    inputmode="numeric"
                    autocomplete="off"
                    maxlength="64"
                >
                <button type="submit">Iniciar sesión</button>
            </form>
            <p class="switch">¿No tienes una cuenta? <a href="?mode=register">Regístrate</a></p>
        <?php endif; ?>
    <?php endif; ?>

    <?php if ($error !== ''): ?>
        <p class="message" role="alert"><?= $escape($error) ?></p>
    <?php endif; ?>
    <?php if ($notice !== ''): ?>
        <p class="message notice" role="status"><?= $escape($notice) ?></p>
    <?php endif; ?>
</main>
<script src="script.js"></script>
</body>
</html>
