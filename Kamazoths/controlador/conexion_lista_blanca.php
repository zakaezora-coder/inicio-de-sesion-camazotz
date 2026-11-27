<?php
// CONEXIÓN: abre la base que contiene los visitantes.
function connectionWhitelist(): PDO
{
    $dsn = 'mysql:host=localhost;port=3306;dbname=camazotz;charset=utf8mb4';

    return new PDO($dsn, 'root', '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
}
