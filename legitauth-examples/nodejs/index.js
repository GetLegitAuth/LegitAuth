const { LegitAuthApp } = require('../../sdk/legitauth');

const app = new LegitAuthApp(
    'YourAppName',
    'YourOwnerId',
    'YourAppSecret',
    '1.0'
);

async function run() {
    await app.init();

    const success = await app.license('LEGIT-XXXX-XXXX-XXXX');
    if (success) {
        console.log('Authorized user:', app.user_data.username);
        console.log('Expires at:', app.user_data.expires_at);
    } else {
        console.log('Auth failed:', app.response.message);
    }
}

run();
