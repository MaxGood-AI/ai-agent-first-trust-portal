/* Trust Portal - opening a single-use key link.
 *
 * The link's secret is the URL fragment, which a browser never sends in a request. This script reads it,
 * removes it from the address bar and sends it in the body of one POST when the button is pressed, so the
 * secret reaches no request path, query string, server log or audit row, and merely opening the link (for
 * example by a mail scanner) consumes nothing. The key in the reply is shown once on this page.
 */
(function () {
    'use strict';

    var token = window.location.hash.replace(/^#/, '');
    var button = document.getElementById('claim-button');
    if (!button) { return; }
    var start = document.getElementById('claim-start');
    var errorBox = document.getElementById('claim-error');
    var done = document.getElementById('claim-done');
    var previousRow = document.getElementById('claim-previous');
    var previousInput = document.getElementById('previous_key');

    if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', window.location.pathname);
    }

    document.getElementById('claim-show-previous').addEventListener('click', function (event) {
        event.preventDefault();
        previousRow.hidden = false;
        previousInput.focus();
    });

    function fail(message, askPrevious) {
        errorBox.textContent = message;
        errorBox.hidden = false;
        if (askPrevious) {
            previousRow.hidden = false;
            previousInput.focus();
        }
        button.disabled = false;
    }

    if (!token) {
        button.disabled = true;
        fail('This link is incomplete. Open the link in your email again, or ask your Security Officer for a new link.', false);
        return;
    }

    button.addEventListener('click', function () {
        button.disabled = true;
        errorBox.hidden = true;
        var body = { token: token };
        if (previousInput.value) { body.previous_key = previousInput.value; }
        fetch('/people/claim', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify(body)
        }).then(function (response) {
            return response.json().then(function (data) { return { ok: response.ok, data: data }; });
        }).then(function (result) {
            if (!result.ok) {
                fail(result.data.error || 'This link could not be used.', !!result.data.previous_key_required);
                return;
            }
            token = '';
            previousInput.value = '';
            start.hidden = true;
            document.getElementById('claim-name').textContent = result.data.name;
            document.getElementById('claim-key').textContent = result.data.api_key;
            done.hidden = false;
        }).catch(function () {
            fail('The request failed. Check your connection and press the button again.', false);
        });
    });
}());
