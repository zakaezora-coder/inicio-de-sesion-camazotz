<?php
declare(strict_types=1);

// Inicio de sesion
// Preparamos la sesion y el token para cuidar los formularios.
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

// Datos de la pantalla
// Guardamos avisos y el rol para saber que mostrar.
$error = '';
$notice = is_string($_SESSION['flash_notice'] ?? null) ? $_SESSION['flash_notice'] : '';
unset($_SESSION['flash_notice']);
$email = '';
$mode = ($_GET['mode'] ?? 'login') === 'register' ? 'register' : 'login';
$loggedIn = isset($_SESSION['user_id']);
$isSuperAdmin = $loggedIn && ($_SESSION['user_role'] ?? '') === 'superadmin';
$isAdmin = $loggedIn && in_array($_SESSION['user_role'] ?? '', ['admin', 'superadmin'], true);
$registrationComplete = !empty($_SESSION['registration_complete']);
$adminVerificationCode = getenv('CAMAZOTZ_ADMIN_CODE');
$superAdminVerificationCode = getenv('CAMAZOTZ_SUPERADMIN_CODE');
$pdo = null;

// Base de datos
// De aqui salen las cuentas que guarda Camazotz.
try {
    $pdo = new PDO(
        'mysql:host=localhost;dbname=camazotz;charset=utf8mb4',
        'root',
        '',
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]
    );
} catch (PDOException $exception) {
    $error = 'No se pudo conectar con MySQL. Verifica que MySQL esté iniciado y que los datos de conexión sean correctos.';
}

// Formularios
// Revisamos lo que mando cada formulario.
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
    // Entrar a la cuenta
    // El codigo decide si entra como usuario o admin.
    } elseif ($action === 'login') {
        $mode = 'login';
        $email = strtolower(trim((string) ($_POST['email'] ?? '')));
        $password = (string) ($_POST['password'] ?? '');
        $verificationCode = (string) ($_POST['verification_code'] ?? '');
        $expectedCode = $email === 'admin@gmail.com'
            ? $superAdminVerificationCode
            : $adminVerificationCode;

        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $password === '') {
            $error = 'Escribe un correo válido y tu contraseña.';
        } elseif ($verificationCode !== '' && $expectedCode === false) {
            $error = $email === 'admin@gmail.com'
                ? 'El código del administrador mayor no está configurado en Apache.'
                : 'El código de administrador no está configurado en Apache.';
        } elseif (
            $verificationCode !== ''
            && !hash_equals($expectedCode, $verificationCode)
        ) {
            $error = 'El código de verificación no es correcto.';
        } elseif (hash_equals('guardia@gmail.com', $email) && hash_equals('1234', $password)) {
            session_regenerate_id(true);
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $_SESSION['user_id'] = 1;
            $_SESSION['user_email'] = 'guardia@gmail.com';
            $_SESSION['user_role'] = $verificationCode === '' ? 'usuario' : 'admin';
            header('Location: ' . $_SERVER['PHP_SELF']);
            exit;
        } elseif ($pdo !== null) {
            try {
                $statement = $pdo->prepare(
                    'SELECT id, correo, contrasena_hash, rol FROM usuarios WHERE correo = :correo LIMIT 1'
                );
                $statement->execute(['correo' => $email]);
                $account = $statement->fetch();

                if ($account && password_verify($password, (string) $account['contrasena_hash'])) {
                    if (!in_array($account['rol'], ['admin', 'superadmin', 'guardia', 'usuario'], true)) {
                        $error = 'La cuenta tiene un rol no válido. Contacta al responsable de la aplicación.';
                    } else {
                        if ($email === 'admin@gmail.com' && $verificationCode !== '' && $account['rol'] !== 'superadmin') {
                            $promote = $pdo->prepare(
                                "UPDATE usuarios SET rol = 'superadmin' WHERE id = :id"
                            );
                            $promote->execute(['id' => (int) $account['id']]);
                            $account['rol'] = 'superadmin';
                        }
                        session_regenerate_id(true);
                        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                        $_SESSION['user_id'] = (int) $account['id'];
                        $_SESSION['user_email'] = (string) $account['correo'];
                        $_SESSION['user_role'] = $verificationCode === ''
                            ? 'usuario'
                            : ($email === 'admin@gmail.com' && $account['rol'] === 'superadmin'
                                ? 'superadmin'
                                : 'admin');
                        header('Location: ' . $_SERVER['PHP_SELF']);
                        exit;
                    }
                } elseif ($account && (password_get_info((string) $account['contrasena_hash'])['algo'] ?? null) === null) {
                    $error = 'La contraseña de esa cuenta está guardada sin cifrar. Debe actualizarse usando un hash de PHP.';
                } else {
                    $error = 'El correo o la contraseña no son correctos.';
                }
            } catch (PDOException $exception) {
                $error = 'No se pudo consultar la cuenta en la base de datos.';
            }
        }
    // Crear una cuenta
    // La contrasena se guarda protegida y con su rol.
    } elseif ($action === 'register') {
        $mode = 'register';
        $name = trim((string) ($_POST['name'] ?? ''));
        $email = strtolower(trim((string) ($_POST['email'] ?? '')));
        $password = (string) ($_POST['password'] ?? '');
        $passwordConfirmation = (string) ($_POST['password_confirmation'] ?? '');
        $registrationCode = (string) ($_POST['verification_code'] ?? '');
        $isSuperAdminRegistration = $email === 'admin@gmail.com';
        $registrationExpectedCode = $isSuperAdminRegistration
            ? $superAdminVerificationCode
            : $adminVerificationCode;

        if ($name === '' || strlen($name) > 100) {
            $error = 'Escribe un nombre de hasta 100 caracteres.';
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $error = 'Escribe un correo electrónico válido.';
        } elseif (hash_equals('guardia@gmail.com', $email)) {
            $error = 'Ese correo está reservado para la cuenta del guardia.';
        } elseif (strlen($password) < 3) {
            $error = 'La contraseña debe tener al menos 3 caracteres.';
        } elseif ($password !== $passwordConfirmation) {
            $error = 'Las contraseñas no coinciden.';
        } elseif ($isSuperAdminRegistration && $registrationCode === '') {
            $error = 'La cuenta admin@gmail.com requiere su código único.';
        } elseif ($registrationCode !== '' && $registrationExpectedCode === false) {
            $error = $isSuperAdminRegistration
                ? 'El código del administrador mayor no está configurado en Apache.'
                : 'El código de administrador no está configurado en Apache.';
        } elseif (
            $registrationCode !== ''
            && !hash_equals($registrationExpectedCode, $registrationCode)
        ) {
            $error = 'El código de verificación no es correcto.';
        } elseif ($pdo !== null) {
            try {
                $role = $isSuperAdminRegistration
                    ? 'superadmin'
                    : ($registrationCode === '' ? 'usuario' : 'admin');
                $statement = $pdo->prepare(
                    'INSERT INTO usuarios (nombre, correo, contrasena_hash, rol)
                    VALUES (:nombre, :correo, :contrasena_hash, :rol)'
                );
                $statement->execute([
                    'nombre' => $name,
                    'correo' => $email,
                    'contrasena_hash' => password_hash($password, PASSWORD_DEFAULT),
                    'rol' => $role,
                ]);
                session_regenerate_id(true);
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                $_SESSION['user_id'] = (int) $pdo->lastInsertId();
                $_SESSION['user_email'] = $email;
                $_SESSION['user_role'] = $role;
                $_SESSION['registration_complete'] = true;
                header('Location: ' . $_SERVER['PHP_SELF']);
                exit;
            } catch (PDOException $exception) {
                $error = $exception->getCode() === '23000'
                    ? 'Ya existe una cuenta con ese correo.'
                    : 'No se pudo guardar la cuenta en la base de datos.';
            }
        }
    // Editar o borrar cuentas
    // Cada admin puede hacer cosas distintas.
    } elseif ($action === 'update_user' || $action === 'delete_user') {
        if (!$isAdmin || $pdo === null) {
            $error = 'Solo una sesión de administrador puede administrar las cuentas.';
        } else {
            $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
            $managedRoles = $isSuperAdmin
                ? "'usuario', 'admin', 'superadmin'"
                : "'usuario'";

            if ($targetId === false || $targetId === null || $targetId < 1) {
                $error = 'La cuenta seleccionada no es válida.';
            } else {
                try {
                    if ($action === 'update_user') {
                        $newName = trim((string) ($_POST['name'] ?? ''));
                        $newEmail = strtolower(trim((string) ($_POST['email'] ?? '')));
                        if ($newName === '' || strlen($newName) > 100) {
                            $error = 'Escribe un nombre de hasta 100 caracteres.';
                        } elseif (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
                            $error = 'Escribe un correo electrónico válido.';
                        } else {
                            $statement = $pdo->prepare(
                                "UPDATE usuarios SET nombre = :nombre, correo = :correo
                                WHERE id = :id AND id <> :current_id AND rol IN ($managedRoles)"
                            );
                            $statement->execute([
                                'nombre' => $newName,
                                'correo' => $newEmail,
                                'id' => $targetId,
                                'current_id' => (int) $_SESSION['user_id'],
                            ]);
                            if ($statement->rowCount() > 0) {
                                $_SESSION['flash_notice'] = 'La cuenta se actualizó correctamente.';
                                header('Location: ' . $_SERVER['PHP_SELF']);
                                exit;
                            }
                            $error = 'No se encontró la cuenta o no hubo cambios.';
                        }
                    } else {
                        $statement = $pdo->prepare(
                            "DELETE FROM usuarios
                            WHERE id = :id AND id <> :current_id AND rol IN ($managedRoles)"
                        );
                        $statement->execute([
                            'id' => $targetId,
                            'current_id' => (int) $_SESSION['user_id'],
                        ]);
                        if ($statement->rowCount() > 0) {
                            $_SESSION['flash_notice'] = 'La cuenta se eliminó correctamente.';
                            header('Location: ' . $_SERVER['PHP_SELF']);
                            exit;
                        }
                        $error = 'No se encontró una cuenta de usuario para eliminar.';
                    }
                } catch (PDOException $exception) {
                    $error = $exception->getCode() === '23000'
                        ? 'Ese correo ya está registrado en otra cuenta.'
                        : 'No se pudo completar el cambio en la base de datos.';
                }
            }
        }
    } else {
        $error = 'La opción solicitada no es válida.';
    }
}

// Cargar las cuentas
// Solo el admin ve esta lista.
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

// Mostrar los datos
// Asi un texto de la tabla no se toma como codigo.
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
    <title>Camazotz</title>
    <style>
        /* Estilos generales */
        :root {
            color-scheme: light;
            font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
            color: #172b4d;
            background: #f2f6fa;
        }

        * {
            box-sizing: border-box;
        }

        body {
            min-height: 100vh;
            margin: 0;
            display: grid;
            place-items: center;
            padding: 24px;
        }

        main {
            width: min(100%, 420px);
            padding: 36px;
            border: 1px solid #e1e8f0;
            border-radius: 16px;
            background: #fff;
            box-shadow: 0 12px 36px rgb(23 43 77 / 8%);
        }

        main.wide {
            width: min(100%, 1000px);
        }

        h1 {
            margin: 0 0 8px;
            font-size: 1.7rem;
            text-align: center;
        }

        .subtitle {
            margin: 0 0 28px;
            color: #5d6b82;
        }

        label {
            display: block;
            margin: 18px 0 7px;
            font-weight: 600;
        }

        input {
            width: 100%;
            padding: 12px 13px;
            border: 1px solid #b9c5d4;
            border-radius: 8px;
            font: inherit;
        }

        input:focus {
            outline: 3px solid #d5e8ff;
            border-color: #1769aa;
        }

        /* Campo para ver la contrasena */
        .password-field {
            display: flex;
            align-items: stretch;
            gap: 8px;
        }

        .password-field input {
            flex: 1;
            min-width: 0;
        }

        button {
            width: 100%;
            margin-top: 24px;
            padding: 13px;
            border: 0;
            border-radius: 8px;
            background: #1769aa;
            color: #fff;
            font: inherit;
            font-weight: 700;
            cursor: pointer;
        }

        button:hover {
            background: #105687;
        }

        .password-toggle {
            width: auto;
            margin: 0;
            padding: 10px 12px;
            white-space: nowrap;
        }

        .message {
            margin: 18px 0 0;
            padding: 12px;
            border-radius: 8px;
            background: #fff1f0;
            color: #a12622;
        }

        .notice {
            background: #eaf6ed;
            color: #216e39;
        }

        .switch {
            margin: 20px 0 0;
            text-align: center;
            color: #5d6b82;
        }

        .switch a {
            color: #1769aa;
            font-weight: 600;
        }

        /* Tabla y botones para editar o borrar */
        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }

        th,
        td {
            padding: 12px;
            border-bottom: 1px solid #e1e8f0;
            vertical-align: middle;
        }

        th {
            background: #f2f6fa;
        }

        .actions,
        .inline-form {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .inline-form input {
            min-width: 180px;
        }

        .edit-form {
            display: flex;
            flex-wrap: wrap;
            align-items: end;
            gap: 8px;
        }

        .edit-form label {
            margin: 0;
        }

        .small-button {
            width: auto;
            margin: 0;
            padding: 9px 12px;
        }

        .action-link {
            color: #1769aa;
            font-weight: 600;
        }

        @media (max-width: 600px) {
            main,
            main.wide {
                padding: 24px;
            }

            .inline-form,
            .edit-form,
            .actions {
                align-items: stretch;
                flex-direction: column;
            }
        }
    </style>
</head>
<body>
<main class="<?= $isAdmin ? 'wide' : '' ?>">
    <!-- Bienvenida y tabla del admin -->
    <?php if ($loggedIn): ?>
        <?php if ($registrationComplete): ?>
            <h1>¡Gracias por registrarte!</h1>
            <p class="subtitle">Tu cuenta se creó correctamente.</p>
        <?php else: ?>
            <h1>¡Bienvenido a Camazotz!</h1>
            <p class="subtitle">Sesión iniciada como <?= $escape((string) $_SESSION['user_email']) ?>.</p>
        <?php endif; ?>
        <?php if ($isAdmin): ?>
            <h2>Cuentas registradas</h2>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Nombre</th>
                            <th>Correo electrónico</th>
                            <th>Rol</th>
                            <th>Fecha de registro</th>
                            <th>Acciones</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if ($users === []): ?>
                            <tr><td colspan="6">No hay cuentas registradas.</td></tr>
                        <?php else: ?>
                            <?php foreach ($users as $user): ?>
                                <?php $userId = (int) $user['id']; ?>
                                <?php
                                $canManageUser = $userId !== (int) $_SESSION['user_id']
                                    && (
                                        $user['rol'] === 'usuario'
                                        || (
                                            $isSuperAdmin
                                            && in_array($user['rol'], ['admin', 'superadmin'], true)
                                        )
                                    );
                                ?>
                                <tr>
                                    <td><?= $userId ?></td>
                                    <?php if ($editUserId === $userId && $canManageUser): ?>
                                        <td colspan="2">
                                            <form method="post" class="edit-form">
                                                <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
                                                <input type="hidden" name="action" value="update_user">
                                                <input type="hidden" name="user_id" value="<?= $userId ?>">
                                                <label>
                                                    Nombre
                                                    <input
                                                        name="name"
                                                        type="text"
                                                        maxlength="100"
                                                        value="<?= $escape((string) $user['nombre']) ?>"
                                                        required
                                                    >
                                                </label>
                                                <label>
                                                    Correo
                                                    <input
                                                        name="email"
                                                        type="email"
                                                        value="<?= $escape((string) $user['correo']) ?>"
                                                        required
                                                    >
                                                </label>
                                                <button class="small-button" type="submit">Guardar</button>
                                                <a class="action-link" href="<?= $escape($_SERVER['PHP_SELF']) ?>">Cancelar</a>
                                            </form>
                                        </td>
                                    <?php else: ?>
                                        <td><?= $escape((string) $user['nombre']) ?></td>
                                        <td><?= $escape((string) $user['correo']) ?></td>
                                    <?php endif; ?>
                                    <td><?= $escape((string) $user['rol']) ?></td>
                                    <td><?= $escape((string) $user['fecha_registro']) ?></td>
                                    <td>
                                        <?php if ($canManageUser): ?>
                                            <div class="actions">
                                                <?php if ($editUserId !== $userId): ?>
                                                    <a class="action-link" href="?edit=<?= $userId ?>">Editar</a>
                                                <?php endif; ?>
                                                <form method="post" onsubmit="return confirm('¿Seguro que quieres borrar esta cuenta?');">
                                                    <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
                                                    <input type="hidden" name="action" value="delete_user">
                                                    <input type="hidden" name="user_id" value="<?= $userId ?>">
                                                    <button class="small-button" type="submit">Borrar</button>
                                                </form>
                                            </div>
                                        <?php else: ?>
                                            —
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
        <form method="post">
            <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
            <input
                type="hidden"
                name="action"
                value="<?= $registrationComplete ? 'finish_registration' : 'logout' ?>"
            >
            <button type="submit"><?= $registrationComplete ? ($isAdmin ? 'Volver al panel' : 'Volver') : 'Cerrar sesión' ?></button>
        </form>
    <?php else: ?>
        <!-- Formulario para entrar o crear cuenta -->
        <?php if ($mode === 'register'): ?>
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
            <h1>Camazotz</h1>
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
<script>
    // Este boton deja ver la clave o la vuelve a ocultar.
    document.querySelectorAll('[data-password-toggle]').forEach((button) => {
        const passwordInput = document.getElementById(button.dataset.passwordToggle);
        if (!(passwordInput instanceof HTMLInputElement)) {
            return;
        }

        button.addEventListener('click', () => {
            const showPassword = passwordInput.type === 'password';
            passwordInput.type = showPassword ? 'text' : 'password';
            button.textContent = showPassword ? 'Ocultar' : 'Mostrar';
            button.setAttribute('aria-pressed', String(showPassword));
        });
    });
</script>
</body>
</html>

