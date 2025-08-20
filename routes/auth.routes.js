const router = require("express").Router();
const bcryptjs = require("bcryptjs");
const UserModel = require("../models/User.model");
const jwt = require("jsonwebtoken");

//first make a route to create a user with a hashed password
router.post('/signup', async (req, res) => {
    try {
        const salt = bcryptjs.genSaltSync(12)
        const hashedPassword = bcryptjs.hashSync(req.body.password, salt)
        const hashedUser = {
            ...req.body,
            password: hashedPassword
        }

    // now we create the user in the DB
    const newUser = await UserModel.create(hashedUser)
    console.log('user created successfully', newUser)
    res.status(201).json({message: 'user successfully created in DB'})
    } catch (error) {
        console.log(error);         // wird nur angezeigt hier im terminal, nicht im frontend
        res.status(500).json(error) // wenn wir den error zurücksenden, wird er auch im frontend angezeigt
    }
});

// now a login route to find the user by their email and check if they know the password
router.post('/login', async (req, res) => {
    try {
        // we need to find the user based on their email
        const foundUser = await UserModel.findOne({email: req.body.email}) // kommt vom frontend und suchen ihn based on the email > findOne wird dann entweder der User oder null sein 
        if(!foundUser) {
            res.status(400).json({errorMessage: "Email not found"}); // 400 bedeutet, dass man die falsche mail eingefügt hat
        } else {
            // if you found the user based on the email then we can compare the passwords
            const passwordFromFrontend = req.body.password; // comes from the frontend eg: 1234
            const passwordHashedInDB = foundUser.password // comes from the DB eg: "aufihaohgfohih"
            const passwordsMatch = bcryptjs.compareSync(passwordFromFrontend, passwordHashedInDB); // this will return true or false > make sure you use Sync, otherwise u need .then .catch
            // console.log('passwords match ? ', passwordsMatch)
        if(!passwordsMatch) {
            res.status(400).json({errorMessage: "Password incorrect"});
        } else {
            // in this else block the email exist and the PW match
            // hier sind die Daten vom User, die nicht geheim sind und landen dann im JWT Token
            const data = {_id: foundUser._id, username: foundUser.username} // how to find the user in the db with the id
            const authToken = jwt.sign(data, process.env.TOKEN_SECRET, {algorithm: "HS256", expiresIn: "6h"});
            res.status(200).json({message: "Login successful", authToken});
        }
        }
    } catch (error) {
        console.log(error);         
        res.status(500).json(error) 
    }
});

module.exports = router;
