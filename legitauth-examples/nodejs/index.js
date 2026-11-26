const { LegitAuth } = require('../../sdk/legitauth');

const app = new LegitAuth({
    name: 'YourAppName',
    ownerId: 'YourOwnerId',
    secret: 'YourAppSecret',
    version: '1.0'
});

async function run() {
    const success = await app.license('LEGIT-XXXX-XXXX-XXXX');
    if (success) {
        console.log('Authorized user:', app.userData.username);
    } else {
        console.log('Auth failed:', app.response.message);
    }
}

run();
