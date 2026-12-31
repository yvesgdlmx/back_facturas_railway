import validator from 'validator';
import smtp from '../config/correo.js';
import bcrypt from 'bcrypt';
import { createHash, randomBytes } from 'node:crypto';
import { Op } from 'sequelize';
import Usuario from '../models/Usuario.js';

const cookie = 'satx_facturacion';
const duracion = 8 * 60 * 60 * 1000;
const opciones = () => {
    const frontend = new URL(process.env.FRONTEND_URL);
    // Los subdominios públicos de Railway se consideran sitios independientes.
    const railway = frontend.protocol === 'https:' && frontend.hostname.endsWith('.up.railway.app');
    return {
        httpOnly: true, path: '/api',
        secure: process.env.NODE_ENV === 'production' || frontend.protocol === 'https:',
        sameSite: railway ? 'none' : 'strict',
        partitioned: railway
    };
};
const huella = valor => createHash('sha256').update(valor).digest('hex');
const nuevaSesion = () => {
    const token = randomBytes(32).toString('hex');
    return { token, sesion: huella(token), vence: Date.now() + duracion };
};
const publicar = ({ id, nombre, correo, rol, activo }) =>
    ({ id, nombre, correo, rol, activo });
const validarClave = clave => typeof clave === 'string' && clave.trim().length >= 12 &&
    Buffer.byteLength(clave) <= 72 && !clave.includes('\0');
const requisito = 'Use at least 12 characters and no more than 72 bytes.';
const normalizar = valor => typeof valor === 'string' ? valor.trim().toLowerCase() : '';

// Limitar los intentos por origen sin guardar contraseñas ni bloquear la cuenta de otro usuario.
const correoValido = correo => correo.length <= 254 && validator.isEmail(correo, { allow_utf8_local_part: false });
const sinRecuperacion = { recuperacion: null, recuperacion_vence: null };
const intentos = new Map();
let verificacionSMTP;
let verificarDesde = 0;
const limpiar = setInterval(() => {
    for (const [ip, datos] of intentos) if (datos.hasta <= Date.now()) intentos.delete(ip);
}, 60000);
limpiar.unref();
const claveInexistente = bcrypt.hash(randomBytes(32).toString('hex'), 12);

const iniciarSesion = async (req, res) => {
    try {
        const ahora = Date.now();
        let limite = intentos.get(req.ip);
        if (!limite || limite.hasta <= ahora) {
            limite = { cantidad: 0, hasta: ahora + 10 * 60000 };
            intentos.set(req.ip, limite);
        }
        if (++limite.cantidad > 10) {
            res.set('Retry-After', String(Math.ceil((limite.hasta - ahora) / 1000)));
            return res.status(429).json({ message: 'Too many attempts. Try again in a few minutes.' });
        }
        const correo = normalizar(req.body?.correo);
        const clave = req.body?.password;
        const mensaje = 'Incorrect email or password.';
        if (!correoValido(correo) || typeof clave !== 'string' || Buffer.byteLength(clave) > 72) {
            return res.status(401).json({ message: mensaje });
        }
        // Las claves provisionales antiguas no deben convertirse en accesos permanentes.
        const cuenta = await Usuario.unscoped().findOne({ where: { correo, activo: true, temporal: false }, logging: false });
        const coincide = await bcrypt.compare(clave, cuenta?.password ?? await claveInexistente);
        if (!cuenta || cuenta.correo !== correo || !coincide) {
            return res.status(401).json({ message: mensaje });
        }
        const { token, sesion, vence } = nuevaSesion();
        const [cambios] = await Usuario.update({ sesion, vence }, {
            where: { id: cuenta.id, activo: true, password: cuenta.password }, logging: false
        });
        if (!cambios) {
            return res.status(401).json({ message: mensaje });
        }
        intentos.delete(req.ip);
        res.cookie(cookie, token, { ...opciones(), maxAge: duracion }).json({ ...publicar(cuenta), vence });
    } catch (error) {
        console.error('Error al iniciar sesión', error.name);
        res.status(500).json({ message: 'Unable to sign in.' });
    }
}

const solicitarRecuperacion = async (req, res) => {
    try {
        const correo = normalizar(req.body?.correo);
        if (!correoValido(correo)) {
            return res.status(400).json({ message: 'Enter a valid email address.' });
        }
        const origen = new URL(process.env.FRONTEND_URL);
        if (!smtp ||
            (origen.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(origen.hostname))) {
            return res.status(503).json({ message: 'Password reset by email is unavailable. Contact your administrator.' });
        }
        const clave = 'recuperar:' + req.ip;
        const ahora = Date.now();
        let limite = intentos.get(clave);
        if (!limite || limite.hasta <= ahora) {
            limite = { cantidad: 0, hasta: ahora + 15 * 60000 };
            intentos.set(clave, limite);
        }
        if (++limite.cantidad > 10) {
            return res.status(429).json({ message: 'Wait a few minutes before trying again.' });
        }
        // Verificar el buzón antes de consultar al usuario mantiene la respuesta independiente de la cuenta.
        if (ahora >= verificarDesde) {
            verificacionSMTP = smtp.verify();
            verificarDesde = ahora + 60000;
        }
        try {
            await verificacionSMTP;
        } catch (error) {
            console.error('No se pudo verificar el buzón de recuperación', error.code);
            return res.status(503).json({ message: 'Unable to connect to the email service. Try again in a minute.' });
        }
        res.status(202).json({ message: 'If your account is active, you will receive a reset link valid for 20 minutes. Check your spam folder, too.' });
        const cuenta = await Usuario.findOne({ attributes: ['id', 'correo'], where: { correo, activo: true }, logging: false });
        if (!cuenta || cuenta.correo !== correo) return;
        const token = randomBytes(32).toString('hex');
        const recuperacion = huella(token);
        const [cambios] = await Usuario.update({ recuperacion, recuperacion_vence: ahora + 20 * 60000 }, {
            where: { id: cuenta.id, correo, activo: true, [Op.or]: [
                { recuperacion_vence: null }, { recuperacion_vence: { [Op.lte]: ahora + 19 * 60000 } }
            ] }, logging: false
        });
        if (!cambios) return;
        try {
            await smtp.sendMail({
                to: { address: cuenta.correo },
                subject: 'Reset your SATX LAB password',
                text: 'Use the link below to choose a new password. You can use this link once within the next 20 minutes.\n\n' +
                    origen.origin + '/login#restablecer=' + token +
                    '\n\nIf you did not request a password reset, ignore this email. Your password has not changed.'
            });
        } catch (error) {
            await Usuario.update(sinRecuperacion, { where: { recuperacion }, logging: false });
            console.error('Error al enviar el correo de recuperación', error.code);
        }
    } catch (error) {
        console.error('Error al solicitar recuperación', error.name);
        if (!res.headersSent) res.status(500).json({ message: 'Unable to start the password reset process.' });
    }
}

const restablecerClave = async (req, res) => {
    try {
        const { token, password } = req.body ?? {};
        const mensaje = 'This link has expired or has already been used. Request a new one.';
        if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) {
            return res.status(400).json({ message: mensaje });
        }
        if (!validarClave(password)) return res.status(400).json({ message: requisito });
        const recuperacion = huella(token);
        const cuenta = await Usuario.unscoped().findOne({
            attributes: ['id', 'password'],
            where: { recuperacion, activo: true, recuperacion_vence: { [Op.gt]: Date.now() } }, logging: false
        });
        if (!cuenta) return res.status(400).json({ message: mensaje });
        if (await bcrypt.compare(password, cuenta.password)) {
            return res.status(400).json({ message: 'Choose a different password.' });
        }
        const hash = await bcrypt.hash(password, 12);
        const [cambios] = await Usuario.update({
            password: hash, temporal: false, sesion: null, vence: null, ...sinRecuperacion
        }, {
            where: { id: cuenta.id, activo: true, recuperacion, recuperacion_vence: { [Op.gt]: Date.now() } },
            logging: false
        });
        if (!cambios) return res.status(400).json({ message: mensaje });
        res.clearCookie(cookie, opciones()).sendStatus(204);
    } catch (error) {
        console.error('Error al restablecer la contraseña', error.name);
        res.status(500).json({ message: 'Unable to reset your password.' });
    }
}

const verificarSesion = async (req, res, next) => {
    try {
        const token = req.headers.cookie?.split(';').map(c => c.trim())
            .find(c => c.startsWith(cookie + '='))?.slice(cookie.length + 1);
        const mensaje = 'Sign in to continue.';
        if (!token || !/^[a-f0-9]{64}$/.test(token)) {
            return res.status(401).json({ message: mensaje });
        }
        req.sesion = huella(token);
        req.cuenta = await Usuario.findOne({
            attributes: { include: ['vence'] },
            where: { sesion: req.sesion, activo: true, temporal: false, vence: { [Op.gt]: Date.now() } }, logging: false
        });
        if (!req.cuenta) {
            return res.status(401).json({ message: mensaje });
        }
        next();
    } catch (error) {
        console.error('Error al verificar la sesión', error.name);
        res.status(500).json({ message: 'Unable to verify your session.' });
    }
}

const soloAdmin = (req, res, next) => {
    if (req.cuenta.rol !== 'admin') {
        return res.status(403).json({ message: 'Access restricted.' });
    }
    next();
}

const perfil = (req, res) => {
    res.json({ ...publicar(req.cuenta), vence: Number(req.cuenta.vence) });
}

const cerrarSesion = async (req, res) => {
    try {
        await Usuario.update({ sesion: null, vence: null }, { where: { sesion: req.sesion }, logging: false });
        res.clearCookie(cookie, opciones()).sendStatus(204);
    } catch (error) {
        console.error('Error al cerrar la sesión', error.name);
        res.status(500).json({ message: 'Unable to sign out.' });
    }
}

const cambiarClave = async (req, res) => {
    try {
        const { actual, password } = req.body ?? {};
        if (!validarClave(password)) {
            return res.status(400).json({ message: requisito });
        }
        const cuenta = await Usuario.unscoped().findByPk(req.cuenta.id, { logging: false });
        if (typeof actual !== 'string' || Buffer.byteLength(actual) > 72 || !await bcrypt.compare(actual, cuenta.password)) {
            return res.status(400).json({ message: 'Your current password is incorrect.' });
        }
        if (actual === password) {
            return res.status(400).json({ message: 'Choose a different password.' });
        }
        const hash = await bcrypt.hash(password, 12);
        const { token, sesion, vence } = nuevaSesion();
        const [cambios] = await Usuario.update({ password: hash, temporal: false, sesion, vence, ...sinRecuperacion }, {
            where: { id: cuenta.id, activo: true, sesion: req.sesion }, logging: false
        });
        if (!cambios) {
            return res.status(401).json({ message: 'Sign in again.' });
        }
        res.cookie(cookie, token, { ...opciones(), maxAge: duracion }).json({ ...publicar(cuenta), vence });
    } catch (error) {
        console.error('Error al cambiar la contraseña', error.name);
        res.status(500).json({ message: 'Unable to change your password.' });
    }
}

const listarUsuarios = async (req, res) => {
    try {
        const cuentas = await Usuario.findAll({ order: [['nombre', 'ASC']], logging: false });
        res.json(cuentas.map(publicar));
    } catch (error) {
        console.error('Error al obtener los usuarios', error.name);
        res.status(500).json({ message: 'Unable to load users.' });
    }
}

const crearUsuario = async (req, res) => {
    try {
        const { nombre, password } = req.body ?? {};
        const correo = normalizar(req.body?.correo);
        if (typeof nombre !== 'string' || !nombre.trim() || nombre.trim().length > 100 ||
            !correoValido(correo)) {
            return res.status(400).json({ message: 'Check the name and email address.' });
        }
        if (!validarClave(password)) {
            return res.status(400).json({ message: requisito });
        }
        const cuenta = await Usuario.create({
            nombre: nombre.trim(), correo, password: await bcrypt.hash(password, 12), rol: 'usuario', temporal: false
        }, { logging: false });
        res.status(201).json(publicar(cuenta));
    } catch (error) {
        if (error.name === 'SequelizeUniqueConstraintError') {
            return res.status(409).json({ message: 'This email address is already registered.' });
        }
        console.error('Error al crear el usuario', error.name);
        res.status(500).json({ message: 'Unable to create the user.' });
    }
}

const cambiarEstado = async (req, res) => {
    try {
        const id = Number(req.params.id);
        const activo = req.body?.activo;
        if (!Number.isSafeInteger(id) || id === req.cuenta.id || typeof activo !== 'boolean') {
            return res.status(400).json({ message: 'This account cannot be modified.' });
        }
        const [cambios] = await Usuario.update({ activo, sesion: null, vence: null, ...sinRecuperacion }, {
            where: { id, activo: !activo }, logging: false
        });
        if (!cambios) {
            return res.status(409).json({ message: 'Refresh the user list.' });
        }
        res.sendStatus(204);
    } catch (error) {
        console.error('Error al cambiar el estado del usuario', error.name);
        res.status(500).json({ message: 'Unable to update the account status.' });
    }
}

export {
    iniciarSesion,
    solicitarRecuperacion,
    restablecerClave,
    verificarSesion,
    soloAdmin,
    perfil,
    cerrarSesion,
    cambiarClave,
    listarUsuarios,
    crearUsuario,
    cambiarEstado
}
