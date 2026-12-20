'use strict';
const { createApp } = require('./src/app');

const port = Number(process.env.PORT || 3000);
const app = createApp();
app.listen(port, () => {
  console.log(`ChainlySSO SSO Portal listening on http://localhost:${port}`);
  console.log('Demo account: chainly@chainly.id / chainly-demo');
});
