const { createServer } = require('./server');

const server = createServer();
server.listen(3000, '127.0.0.1', () => {
  console.log('Local security demo listening at http://127.0.0.1:3000');
});

function stop() {
  server.close((error) => {
    if (error) {
      console.error(error.message);
      process.exitCode = 1;
    }
  });
}

process.once('SIGINT', stop);
process.once('SIGTERM', stop);
