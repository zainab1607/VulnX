document.querySelectorAll('[data-toggle-password]').forEach((button) => {
    button.addEventListener('click', () => {
        const input = document.getElementById(button.dataset.togglePassword);
        const visible = input.type === 'password';
        input.type = visible ? 'text' : 'password';
        button.textContent = visible ? 'Hide' : 'Show';
        button.setAttribute('aria-pressed', String(visible));
    });
});

document.querySelectorAll('.auth-form').forEach((form) => {
    const confirmation = form.querySelector('#confirm-password');
    const password = form.querySelector('#password');
    const validateConfirmation = () => {
        if (confirmation && password) {
            confirmation.setCustomValidity(
                confirmation.value === password.value ? '' : 'Passwords must match.'
            );
        }
    };
    form.addEventListener('input', validateConfirmation);
    form.addEventListener('submit', (event) => {
        validateConfirmation();
        form.classList.add('show-validation');
        if (!form.checkValidity()) {
            event.preventDefault();
            form.querySelector(':invalid')?.focus();
        }
    });
});
