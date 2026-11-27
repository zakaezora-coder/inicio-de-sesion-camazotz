// CONTRASEÑA: mostrarla o volver a ocultarla.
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
