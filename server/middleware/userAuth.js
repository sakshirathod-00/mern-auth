import jwt from 'jsonwebtoken';

const userAuth = async(req , res, next) => {
    const {token} = req.cookies;

    if(!token){
        return res.json({success:false, message:"Unauthorized access, no token,login again"});

    }

    try{

        const decodedToken = jwt.verify(token, process.env.JWT_SECRET);
        // decoded token will give the user id as we have created token with user id

        if(decodedToken.id){
            req.userId = decodedToken.id;
        }else{      
            return res.json({success:false, message:"Unauthorized access, invalid token"});
        }

        next();

    } catch(error){
        return res.json({success:false, message:error.message});
    }
}

export default userAuth;