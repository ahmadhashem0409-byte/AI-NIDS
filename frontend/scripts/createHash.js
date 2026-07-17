const bcrypt = require("bcrypt");

const password = "password";

bcrypt.hash(password, 10)
.then(hash => {
    console.log(hash);
});