<?php
// VISTA: muestra las cuentas y sus botones.
?>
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
                    $canEditUser = in_array($user['rol'], ['usuario', 'admin'], true);
                    $canDeleteUser = $canEditUser
                        && $userId !== (int) $_SESSION['user_id'];
                    ?>
                    <tr>
                        <td><?= $userId ?></td>
                        <?php if ($editUserId === $userId && $canEditUser): ?>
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
                            <?php if ($canEditUser || $canDeleteUser): ?>
                                <div class="actions">
                                    <?php if ($canEditUser && $editUserId !== $userId): ?>
                                        <a class="action-link" href="?edit=<?= $userId ?>">Editar</a>
                                    <?php endif; ?>
                                    <?php if ($canDeleteUser): ?>
                                        <form method="post" onsubmit="return confirm('¿Seguro que quieres borrar esta cuenta?');">
                                            <input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
                                            <input type="hidden" name="action" value="delete_user">
                                            <input type="hidden" name="user_id" value="<?= $userId ?>">
                                            <button class="small-button" type="submit">Borrar</button>
                                        </form>
                                    <?php endif; ?>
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
