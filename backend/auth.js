import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { body, validationResult } from 'express-validator';
import prisma from './database.js';

const router = express.Router();

const validateRegister = [
    body('email').isEmail().normalizeEmail(),
    body('username').isLength({ min: 3 }).trim().escape(),
    body('password').isLength({ min: 8 }),
    body('firstName').isLength({ min: 2 }).trim().escape(),
    body('lastName').isLength({ min: 2 }).trim().escape(),
];

const validateLogin = [
    body('email').isEmail().normalizeEmail(),
    body('password').isLength({ min: 8 }),
]

router.post('/register', validateRegister, async ( req, res ) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                message: 'validation error',
                error: errors.array(),
            });
        } 

        const { email, username, password, firstName, lastName } = req.body;

        const existingUser = await prisma.user.findFirst({
            where: {
                OR: [{email}, {username}]
            }
        });

        if(existingUser) {
            return res.status(400).json({
                message: 'User Already Exists',
            })
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const user = await prisma.user.create({
            data: {
                email,
                username,
                password: hashedPassword,
                firstName,
                lastName,
            },
            select: {
                id: true,
                email: true,
                username: true,
                firstName: true,
                lastName: true,
                createdAt: true
            }
        });

        const token = jwt.sign(
            { userId: user.id, email: user.email },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN }
        );

        res.status(201).json({
            message: 'user registered succesfully',
            user,
            token,
        });

    }catch (error){
        console.error('registeration error:', error);
        res.status(500).json({
            message: 'Internal server error',
            error: 'something went wrong'
        });
    }
});

//login user
router.post('/login', validateLogin, async (req, res) => {
    try {
        const errors = validationResult(req);

        if(!errors.isEmpty()) {
            return res.status(400).json({
                message: 'Validation error',
                errors: errors.array()
            });
        }

        const { email, password } = req.body;

        const user = await prisma.user.findUnique({
            where: { email }
        });

        if (!user || !user.isActive) {
            return res.status(401).json({
                message: 'invalid user'
            });
        }

        const isValidPassword = await bcrypt.compare(password, user.password);

        if(!isValidPassword) {
            return res.status(401).json({
                message: 'invalid password'
            });
        }

        const token = jwt.sign(
            { userId: user.id, email: user.email },
            process.env.JWT_SECRET,
            {expiresIn: process.env.JWT_EXPIRES_IN}
        );

        res.status(200).json({
            message: 'login successful',
            user: {
                id: user.id,
                email: user.email,
                username: user.username,
                firstName: user.firstName,
                lastName: user.lastName,
            },
            token
        });

    } catch (error) {
        console.error('login error', error);
        res.status(500).json ({
            message: 'internal server error',
            error: process.env.NODE_ENV === 'development' ? error.message : 'something went wrong'
        })
    }
});

router.get('/me', async( req, res ) => {
    try {
        const token = req.headers.authorization?.split(' ')[1];

        if( !token ) {
            return res.status(401).json({
                message: 'unauthorized access'
            })
        }

        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        const user = await prisma.user.findUnique({
            where: { id: decoded.userId },
            select: {
                id: true,
                email: true,
                username: true,
                firstName: true,
                lastName: true,
                createdAt: true
            }
        });

        if( !user ) {
            return res.status(401).json({
                message: 'User not found'
            });
        }

        res.status(200).json({ user });

    } catch (error) {
        console.error('get user error', error);
        res.status(500).json({ 
            message: 'invalid token', 
            error: process.env.NODE_ENV === 'development' ? error.message : 'something went wrong' 
        });
    }
});

router.post('/logout', async( req, res ) => {
    res.json({ message: 'logout successful' });
});

export default router;