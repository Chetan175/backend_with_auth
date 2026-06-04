const userModel = require('../models/user.model');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

async function registerUser(req, res) {
    const { username, email, password,role="user" } = req.body;

    try {
        const existingUser1 = await userModel.findOne({ username });
        const existingUser2 = await userModel.findOne({ email });
        if (existingUser1 ) {
            return res.status(400).json({ message: 'username already exists' });
        }
        if (existingUser2 ) {
            return res.status(400).json({ message: 'email already exists' });
        }

        const hash= await bcrypt.hash(password, 10);

        const newUser = await userModel.create({ username, email, password: hash, role});
        const token = jwt.sign({ id: newUser._id, role: newUser.role }, process.env.JWT_SECRET);
        
        res.cookie('token', token);
        res.status(201).json({ message: 'User registered successfully' });
    } catch (error) {
        res.status(500).json({ message: 'Error registering user' });
    }
}






const loginUser = async (req, res) => {
    const { username,email, password } = req.body;
    const user = await userModel.findOne({ $or: [{ username }, { email }] });
    if(!user) {
        return res.status(401).json({ message: 'Invalid credentials' });
    }
    
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
        return res.status(401).json({ message: 'Invalid credentials' });
    }

    const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET);
    res.cookie('token', token);
    res.status(200).json({ message: 'Login successful' });
}


module.exports = { registerUser, loginUser }; 