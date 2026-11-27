<?php
// CONEXIÓN: abre la base de datos de Kamazoths.
$pdo = null;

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
