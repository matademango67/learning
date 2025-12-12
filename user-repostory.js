import DBLocal from 'db-local';
import bcrypt from 'bcrypt';

import crypto from 'node:crypto'

import { Rondas } from './config.js';
const { Schema } = new DBLocal({path : './db'});

const User = Schema('User', {
    id: { type: String, required : true , unique: true },
    username: { type: String, required : true , unique: true },
    password: { type: String, required : true },
})

export class UserRepository {
    static async create({ username, password }) {
        validation.username(username)
        validation.password(password)
   
    const user = await User.findOne({ username })
    if(user) throw new Error('username already exists')


    const id = crypto.randomUUID()
    const hashedPassword = await bcrypt.hash(password, Rondas) // hashsync es muy lento for lo que hacerlo asyncrono usando await y solo el hash es mejor

    User.create({
        id: id,
        username,
        password: hashedPassword
    }).save()

    return id
}
        
    static async login({ username, password }) {
        validation.username(username)
        validation.password(password)

        const user = User.findOne({ username })
        if(!user) throw new Error('invalid username')

        const isValid = await bcrypt.compare(password, user.password)
        if(!isValid) throw new Error ('invalid password')

            

            const { password: _, ...publicUser } = user
            return publicUser
    }

    static async erased(){
        await User.remove({});
        return 
    }

    static async protected(){
        const users = await User.find({});
        if(!users) throw new Error ('no users found')
        return console.log("you are in the protected route")
    }
}

class validation {
    static async username(username) {
         if (typeof username !== 'string') throw new Error("username must be an string")
         if (username.length < 3) throw new Error ('username must be at least 3 characters long')
}
    static password(password) {
         if (typeof password !== 'string') throw new Error("password must be an string")
         if (password.length < 6) throw new Error ('password must be at least 6 characters long')
}

}