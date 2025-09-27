import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import rateLimit from 'express-rate-limit';
import authRoutes from './auth.js';


//config dotenv
dotenv.config();

//initialize express   
const app = express();
const port = process.env.PORT ||3000;

const limiter = rateLimit({
    windowMs: 15*60*1000,
    max: 100,
    message: 'Too many requests, please try again later.',
})

//middleware
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended:true }));
app.use(limiter);
app.use( cors({
    origin: process.env.Frontend_Url || 'http://localhost:5173',
    credentials: true,
}));

//Routes
app.use('/api/auth', authRoutes);

//routes
app.get('/health', (req, res) => {
    res.send({
        message: 'server is running',
        status: 'success',
        port: port,
    })
})

//Error handling middleware
app.use((err, req, res, next) => {
    res.status(500).json({
        message: 'Internal Server Error',
        status: 'error',
        port: port,
    });
});

app.use( '*', (req, res) => {
    res.status(404).json({
        message: 'route not found',
        path: req.path,
    })
})

//start server
app.listen(port, () => {
    console.log(`server is running on ${port}`)
})