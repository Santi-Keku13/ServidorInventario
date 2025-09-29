// encrypt.js
const bcrypt = require('bcryptjs');

const password = process.argv[2]; // Obtiene la contraseña del argumento de la línea de comandos
const saltRounds = 10;

if (!password) {
  console.log('Por favor, proporciona una contraseña como argumento.');
  console.log('Ejemplo: node encrypt.js mi_contraseña_secreta');
  process.exit(1);
}

bcrypt.hash(password, saltRounds, (err, hash) => {
  if (err) {
    console.error('Error al encriptar la contraseña:', err);
    return;
  }
  console.log('Contraseña encriptada:');
  console.log(hash);
});