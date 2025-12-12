import express from 'express';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';


import { PORT , SECRET_KEY} from './config.js';
import { UserRepository } from './user-repostory.js';
import { json } from 'zod';

const app = express()

app.set('view engine', 'ejs')

app.use(express.json())
app.use(cookieParser())

app.use((req, res, next) => {
  const token = req.cookies.access_token;
  req.session = { user: null }

  try {
    const data = jwt.verify(token, SECRET_KEY)
    req.session.user = data
  } catch {}
  next()
})

app.get('/', (req, res) => {
  const { user } = req.session
  res.render('index', { user })
})

app.post('/login', async (req, res) => {
    const { username , password } = req.body;
    try{
        const user = await UserRepository.login({ username, password})
        const token = jwt.sign (
          {id: user._id, username: user.username} ,
          SECRET_KEY,
          {
            expiresIn: '1h'
          })
        res
        .cookie('access_token' , token , {
          httpOnly: true, // la cookie solo se puede acceder en el servidor 
          secure: process.env.NODE_ENV === 'production', // la cookie solo se puede acceder en https
          sameSite: 'strict', // la cookie solo se puede acceder en el mismo dominio
          maxAge: 1000 * 60 * 60 // la cookie tiene solo 1 hora de duracion
        })
        .send({ user , token })
    } catch (error){
        res.status(400).send({ error: error.message})
    }
})

app.post('/register', async (req, res) => {
  const { username , password } = req.body;
  console.log(req.body)

  try {
    const id = await UserRepository.create({username, password})
    res.send({ id })
  } catch (error){
    res.status(400).send({error: error.message})
  }
  })

app.post('/logout', (req,res) => {
  res.clearCookie('access_token').send() // clearcookie elimina la cookie del navegador
  json({ message: 'Logged out' })
})

app.get('/protected', async (req, res) => {
  await UserRepository.protected();
  const {user } = req.session
  if(!user) return res.status(403).send('Access denied')
    res.render('protected', { user })
})

app.delete('/reset', async (req, res) => {
  await UserRepository.erased(); // ✅ call the function
  res.json({ message: 'Database cleaned' });
});

app.listen(PORT, () => {
  console.log('Example app listening on port ' + PORT + '! ')
})