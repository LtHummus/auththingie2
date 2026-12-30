function clearWebauthnError() {
    const modifyErrorElem = document.getElementById('modify-error');
    modifyErrorElem.classList = "no-error";
}

function clearTagError() {
    const tagErrorElem = document.getElementById('tag-error');
    tagErrorElem.classList = "no-error";
}

document.querySelectorAll('button[data-copy]').forEach(button => {
    button.addEventListener('click', async () => {
        const input = document.getElementById(button.dataset.copy);
        const status = document.getElementById('copy-status');
        try {
            await navigator.clipboard.writeText(input.value);
            status.textContent = input.id === 'client-id'
                ? 'Client ID copied.' : 'Client secret copied.';
        } catch {
            input.focus();
            input.select();
            status.textContent = 'Press ⌘C or Ctrl+C to copy the selected value.';
        }
    });
});
