<?php
// INICIO DE SESIÓN: revisa el correo, la clave y el código.
$mode = 'login';
$email = strtolower(trim((string) ($_POST['email'] ?? '')));
$password = (string) ($_POST['password'] ?? '');
$verificationCode = (string) ($_POST['verification_code'] ?? '');
$verificationRole = null;
$verificationCodeError = '';

// Revisar si el código permite entrar como admin.
if ($verificationCode !== '') {
    if ($email === 'guardia@gmail.com') {
        $verificationCodeError = 'La cuenta del guardia solo puede entrar como usuario. Deja vacío el código.';
    } elseif (hash_equals($adminVerificationCode, $verificationCode)) {
        $verificationRole = 'admin';
    } else {
        $verificationCodeError = 'El código de verificación no es correcto.';
    }
}

// Buscar la cuenta y abrir la sesión.
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $password === '') {
    $error = 'Escribe un correo válido y tu contraseña.';
} elseif ($verificationCodeError !== '') {
    $error = $verificationCodeError;
} elseif (hash_equals('guardia@gmail.com', $email) && hash_equals('1234', $password)) {
    session_regenerate_id(true);
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    $_SESSION['user_id'] = 1;
    $_SESSION['user_email'] = 'guardia@gmail.com';
    $_SESSION['user_role'] = $verificationRole ?? 'usuario';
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
            if (!in_array($account['rol'], ['admin', 'guardia', 'usuario'], true)) {
                $error = 'La cuenta tiene un rol no válido. Contacta al responsable de la aplicación.';
            } else {
                session_regenerate_id(true);
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                $_SESSION['user_id'] = (int) $account['id'];
                $_SESSION['user_email'] = (string) $account['correo'];
                $_SESSION['user_role'] = $verificationRole ?? 'usuario';
                header('Location: ' . $_SERVER['PHP_SELF']);
                exit;
            }
        } elseif (
            $account
            && (password_get_info((string) $account['contrasena_hash'])['algo'] ?? null) === null
        ) {
            $error = 'La contraseña de esa cuenta está guardada sin cifrar. Debe actualizarse usando un hash de PHP.';
        } else {
            $error = 'El correo o la contraseña no son correctos.';
        }
    } catch (PDOException $exception) {
        $error = 'No se pudo consultar la cuenta en la base de datos.';
    }
}
