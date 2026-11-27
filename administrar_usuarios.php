<?php
// CUENTAS: permite editar o borrar desde la tabla.
if (!$isAdmin || $pdo === null) {
    $error = 'Solo una sesión de administrador puede administrar las cuentas.';
} else {
    $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
    $managedRoles = "'usuario', 'admin'";

    if ($targetId === false || $targetId === null || $targetId < 1) {
        $error = 'La cuenta seleccionada no es válida.';
    } else {
        try {
            // EDITAR: cambiar nombre y correo.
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
                        WHERE id = :id AND rol IN ($managedRoles)"
                    );
                    $statement->execute([
                        'nombre' => $newName,
                        'correo' => $newEmail,
                        'id' => $targetId,
                    ]);

                    if ($statement->rowCount() > 0) {
                        if ($targetId === (int) $_SESSION['user_id']) {
                            $_SESSION['user_email'] = $newEmail;
                        }
                        $_SESSION['flash_notice'] = 'La cuenta se actualizó correctamente.';
                        header('Location: ' . $_SERVER['PHP_SELF']);
                        exit;
                    }
                    $error = 'No se encontró la cuenta o no hubo cambios.';
                }
            } else {
                // BORRAR: no permite borrar la cuenta actual.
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
