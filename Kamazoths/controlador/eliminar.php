<?php
class Eliminar{
    private $Numero_Visitante;
    private $Hora_de_entrada;
    private $Hora_de_salida;
    private $CURP;
    private $Nombre;
    private $Apellido;
    private $Fecha;

    public function __construct($Numero_Visitante, $Hora_de_entrada, $Hora_de_salida, $CURP, $Nombre, $Apellido, $Fecha){
        $this->Numero_Visitante = $Numero_Visitante;
        $this->Hora_de_entrada = $Hora_de_entrada;
        $this->Hora_de_salida = $Hora_de_salida;
        $this->CURP = $CURP;
        $this->Nombre = $Nombre;
        $this->Apellido = $Apellido;
        $this->Fecha = $Fecha;
    }
    public function agregar(){
            include('../modelo/conexionbd.php');
    $con = connection();

    $sql = "INSERT INTO user 
        (Numero_Visitante, Hora_de_entrada, Hora_de_salida, CURP, Nombre, Apellido, Fecha)
        VALUES (?, ?, ?, ?, ?, ?, ?)";

    $stmt = mysqli_prepare($con, $sql);
    mysqli_stmt_bind_param($stmt, "ssssi", $nombre, $apellido, $email, $pw, $tipo);
    mysqli_stmt_execute($stmt);
    if($stmt){
            if(mysqli_affected_rows($con) > 0){
                echo "<script>
                alert('Datos dados de alta correctamente');
                window.location.href = '../index.php';
                </script>";
            exit;

            }else{
                echo 'No se eliminó el dato'.mysqli_error($con);
            }
        }else{
            echo 'Error en la consulta'.mysqli_error($con);
        }

    mysqli_stmt_close($stmt);
mysqli_close($con);     



    }

    public function eliminar($Numero_Visitante){
        require_once __DIR__ . '/conexionbd.php';
        $con = connection();
        $stmt = mysqli_prepare($con, 'DELETE FROM lista_negra WHERE Numero_Visitante = ?');

        if (!$stmt) {
            $error = mysqli_error($con);
            mysqli_close($con);
            echo 'Error en la consulta: ' . $error;
            return;
        }

        if (!mysqli_stmt_bind_param($stmt, 'i', $Numero_Visitante) || !mysqli_stmt_execute($stmt)) {
            $error = mysqli_stmt_error($stmt);
            mysqli_stmt_close($stmt);
            mysqli_close($con);
            echo 'Error en la consulta: ' . $error;
            return;
        }

        $eliminado = mysqli_stmt_affected_rows($stmt) > 0;
        mysqli_stmt_close($stmt);
        mysqli_close($con);

        if ($eliminado) {
            echo "<script>
                alert('Datos eliminados correctamente');
                window.location.href = '../view/tabla_negra.php';
            </script>";
            exit;
        }

        echo "<script>
            alert('No se encontró el dato para eliminar');
            window.location.href = '../view/tabla_negra.php';
        </script>";
        exit;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['id'])) {
    $id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

    if ($id === false || $id === null || $id < 1) {
        http_response_code(400);
        exit('El identificador del registro no es válido.');
    }

    $user = new Eliminar('', '', '', '', '', '', '');
    $user->eliminar($id);
}
?>
