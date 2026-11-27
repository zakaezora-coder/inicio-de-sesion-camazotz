<?php
include('../controlador/eliminar.php');
if ($_SERVER["REQUEST_METHOD"] == 'GET' && isset($_GET['Numero_Visitante'])) {
    
    $id = ($_GET['Numero_Visitante']);
  
 if(empty($id)){
    echo 'Campos vacios';

 }else{
     $user = new Eliminar("", "", "", "", "", "", "");
    $user->eliminar($id);
 }   
}

?>
