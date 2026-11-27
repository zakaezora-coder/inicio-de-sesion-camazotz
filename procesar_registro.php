<?php
// REGISTRO: revisa los datos y crea la cuenta.
$mode = 'register';
$name = trim((string) ($_POST['name'] ?? ''));
$email = strtolower(trim((string) ($_POST['email'] ?? '')));
$password = (string) ($_POST['password'] ?? '');
$passwordConfirmation = (string) ($_POST['password_confirmation'] ?? '');
$registrationCode = (string) ($_POST['verification_code'] ?? '');
$registrationRole = null;
$registrationCodeError = '';

// Revisar si el código crea una cuenta de admin.
if ($registrationCode !== '') {
    if (hash_equals($adminVerificationCode, $registrationCode)) {
        $registrationRole = 'admin';
    } else {
        $registrationCodeError = 'El código de verificación no es correcto.';
    }
}

// Revisar los datos antes de guardar.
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
} elseif ($registrationCodeError !== '') {
    $error = $registrationCodeError;
} elseif ($pdo !== null) {
    // Guardar la cuenta y abrir su sesión.
    try {
        $role = $registrationRole ?? 'usuario';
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
