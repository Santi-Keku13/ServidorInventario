const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());

// Configuración para Supabase
const db = new Pool({
  host: process.env.DB_HOST || 'db.supabase.co',
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD || 'tu-password-de-supabase',
  database: process.env.DB_NAME || 'postgres',
  port: process.env.DB_PORT || 5432,
  ssl: { rejectUnauthorized: false }
});

// Verificar conexión
db.connect((err, client, release) => {
  if (err) {
    console.error('Error al conectar a Supabase:', err);
  } else {
    console.log('Conectado a Supabase PostgreSQL');
    release();
  }
});

// Middleware de autenticación
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Token de acceso requerido.' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'mi_secreto_super_seguro', (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Token inválido.' });
    }
    req.user = user;
    next();
  });
};

// Rutas de autenticación
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ message: 'Usuario y contraseña son requeridos.' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await db.query(
      'INSERT INTO users (username, password) VALUES ($1, $2) RETURNING id, username',
      [username, hashedPassword]
    );
    res.status(201).json({ 
      message: 'Usuario registrado con éxito.',
      user: result.rows[0]
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ message: 'El usuario ya existe.' });
    }
    console.error('Error en registro:', err);
    res.status(500).json({ message: 'Error al registrar el usuario.' });
  }
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Usuario y contraseña son requeridos.' });
  }

  try {
    const result = await db.query('SELECT * FROM users WHERE username = $1', [username]);
    
    if (result.rows.length === 0) {
      return res.status(401).json({ message: 'Credenciales inválidas.' });
    }

    const user = result.rows[0];
    const isPasswordValid = await bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      return res.status(401).json({ message: 'Credenciales inválidas.' });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username }, 
      process.env.JWT_SECRET || 'mi_secreto_super_seguro', 
      { expiresIn: '24h' }
    );
    
    res.json({ 
      message: 'Login exitoso', 
      token,
      user: { id: user.id, username: user.username }
    });
  } catch (err) {
    console.error('Error en login:', err);
    res.status(500).json({ message: 'Error en el servidor.' });
  }
});

// Rutas de productos (protegidas)
app.get('/api/products', authenticateToken, async (req, res) => {
  try {
    const result = await db.query('SELECT * FROM products ORDER BY id');
    res.json(result.rows);
  } catch (err) {
    console.error('Error obteniendo productos:', err);
    res.status(500).json({ message: 'Error al obtener los productos.' });
  }
});

app.post('/api/products', authenticateToken, async (req, res) => {
  const { barcode, description, quantity } = req.body;

  if (!barcode || !description || quantity === undefined) {
    return res.status(400).json({ message: 'Código de barras, descripción y cantidad son requeridos.' });
  }

  try {
    const result = await db.query(
      'INSERT INTO products (barcode, description, quantity) VALUES ($1, $2, $3) RETURNING *',
      [barcode, description, quantity]
    );
    res.status(201).json({ 
      message: 'Producto agregado con éxito.', 
      product: result.rows[0] 
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ message: 'El código de barras ya existe.' });
    }
    console.error('Error agregando producto:', err);
    res.status(500).json({ message: 'Error al agregar el producto.' });
  }
});

app.put('/api/products/:id', authenticateToken, async (req, res) => {
  const { id } = req.params;
  const { barcode, description, quantity } = req.body;

  if (!barcode || !description || quantity === undefined) {
    return res.status(400).json({ message: 'Código de barras, descripción y cantidad son requeridos.' });
  }

  try {
    const result = await db.query(
      'UPDATE products SET barcode = $1, description = $2, quantity = $3 WHERE id = $4 RETURNING *',
      [barcode, description, quantity, id]
    );
    
    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Producto no encontrado.' });
    }
    
    res.json({ 
      message: 'Producto actualizado con éxito.', 
      product: result.rows[0] 
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ message: 'El código de barras ya existe.' });
    }
    console.error('Error actualizando producto:', err);
    res.status(500).json({ message: 'Error al actualizar el producto.' });
  }
});

app.delete('/api/products/:id', authenticateToken, async (req, res) => {
  const { id } = req.params;

  try {
    const result = await db.query('DELETE FROM products WHERE id = $1 RETURNING *', [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Producto no encontrado.' });
    }
    
    res.json({ message: 'Producto eliminado con éxito.' });
  } catch (err) {
    console.error('Error eliminando producto:', err);
    res.status(500).json({ message: 'Error al eliminar el producto.' });
  }
});

// Ruta de salud
app.get('/health', async (req, res) => {
  try {
    await db.query('SELECT 1');
    res.json({ 
      status: 'OK', 
      message: 'API y base de datos funcionando correctamente',
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(500).json({ 
      status: 'Error', 
      message: 'Error en la base de datos',
      timestamp: new Date().toISOString()
    });
  }
});

app.listen(PORT, () => {
  console.log(`Servidor en ejecución en http://localhost:${PORT}`);
});