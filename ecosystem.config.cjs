// PM2 process file for the VM / bare-metal path in DEPLOYMENT.md.
//
// `.cjs`, because package.json declares "type": "module": as ecosystem.config.js
// this file was parsed as an ES module and `module.exports` threw before PM2
// read a single app. It runs the BUILT server (npm run build → dist/index.js)
// with the same env-file flag `npm start` uses, so .env is read; it used to run
// the TypeScript source through tsx with no env file, and server/db.ts threw
// "DATABASE_URL must be set" on the first start (2026-10-12).
module.exports = {
  apps: [{
    name: 'exsiem',
    script: 'dist/index.js',
    node_args: '--env-file-if-exists=.env',
    instances: 1,
    autorestart: true,
    watch: false,
    max_memory_restart: '1G',
    env: {
      NODE_ENV: 'production',
      PORT: 5000
    },
    env_production: {
      NODE_ENV: 'production',
      PORT: 5000
    },
    error_file: './logs/err.log',
    out_file: './logs/out.log',
    log_file: './logs/combined.log',
    time: true
  }]
};
