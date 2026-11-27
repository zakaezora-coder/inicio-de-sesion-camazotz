<?php
// CONEXIÓN: abrir la base de datos de Kamazoths.
function connection()
{
    $host = 'localhost';
    $port = 3306;
    $user = 'root';
    $pass = '';
    $database = 'camazotz';
    $connection = mysqli_connect($host, $user, $pass, $database, $port);

    // Revisar que MySQL responda.
    if (!$connection) {
        die('Error de conexión: ' . mysqli_connect_error());
    }

    // Usar letras y acentos correctamente.
    mysqli_set_charset($connection, 'utf8');

    return $connection;
}