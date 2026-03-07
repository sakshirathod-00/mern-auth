import userModel from '../models/userModel.js';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import transporter from '../config/nodemailer.js';

export const register = async(req,res)=>{
    const {name,email,password} = req.body;

    if(!name || !email || !password){
        return res.json({success:false, message:"All fields are required"});
    }

    try{
        const existingUser = await userModel.findOne({email});
        if(existingUser){
            return res.json({success:false, message:"User already exists"});
        }
        const hashedPassword = await bcrypt.hash(password,10);

        const user = new userModel({
            name,
            email,
            password: hashedPassword
        });
        await user.save();

        const token = jwt.sign({id: user._id},process.env.JWT_SECRET,{ expiresIn: '7d' });

        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        })
         //sending welcome email
        const mailOptions = {
            from: process.env.SENDER_EMAIL,
            to: email,
            subject: 'Welcome to Our Platform!',
            text: `Hello ${name},\n\nThank you for registering on our platform. We're excited to have you on board!\n\nBest regards,\nThe Team`
        }

        await transporter.sendMail(mailOptions);

       return  res.json({success:true, message:"User registered successfully"});


    } catch(error){
       return res.json({success:false, message:error.message});
    }
}

export const login = async(req,res)=>{
    const {email,password} = req.body;

    if(!email || !password){
        return res.json({success:false, message:"All fields are required"});
    }

    try{

        const user = await userModel.findOne({email});
        if(!user){
            return res.json({success:false, message:"User does not exist"});
        }
        const isPasswordMatched = await bcrypt.compare(password, user.password);
        if(!isPasswordMatched){
            return res.json({success:false, message:"Invalid credentials"});
        }

        const token = jwt.sign({id: user._id},process.env.JWT_SECRET,{ expiresIn: '7d' });

        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        });

        return res.json({success:true, message:"Login successful"});

    } catch(error){
       return res.json({success:false, message:error.message});
    }

}

export const logout = async(req,res)=>{
    try{
        res.clearCookie('token',{
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
        });
        return res.json({success:true, message:"Logged out" })
    } catch(error){
       return res.json({success:false, message:error.message});
    }
}

// send verification otp 

export const sendVerifyOtp = async (req,res)=>{
    try{

        const userId = req.userId;

        const user = await userModel.findById(userId);

        if(user.isAccountVerified){
            return res.json({success:false, message:"Account already verified"});
        }

      const otp = String(Math.floor(100000+ Math.random()*90000));

      user.verifyOtp = otp;
        user.verifyOtpExpireAt = Date.now() + 10*60*1000; // 10 minutes

        await user.save();

        const mailOptions = {
            from: process.env.SENDER_EMAIL,
            to: user.email,
            subject: 'Verify Your Account',
            text: `Hello ${user.name},\n\nYour verification OTP is: ${otp}\n\nPlease enter this code to verify your account.`
        }

        await transporter.sendMail(mailOptions);

        return res.json({success:true, message:"Verification OTP sent successfully"});

    } catch(error){
         return res.json({success:false, message:error.message});
    }
}

//verify email using otp
export const verifyEmail = async(req,res)=>{
     const userId = req.userId;
    const {otp} = req.body;

    if(!userId || !otp){
        return res.json({success:false, message:"All fields are required"});
    }
    try{

        const user = await userModel.findById(userId);

        if(!user){
            return res.json({success:false, message:"User not found"});
        }
        if(user.verifyOtp === '' || user.verifyOtp != otp){
            return res.json({success:false, message:"Invalid OTP"});
        }
        if(user.verifyOtpExpireAt < Date.now()){
            return res.json({success:false, message:"OTP has expired"});
        }

        user.isAccountVerified = true;
        user.verifyOtp = '';
        user.verifyOtpExpireAt = 0;

        await user.save();
        return res.json({success:true, message:"Account verified successfully"});

    } catch(error){
         return res.json({success:false, message:error.message});
    }
}

// check user is authenticated

export const isAuthenticated = async(req,res)=>{
    try{
        return res.json({success: true});
    } catch(error){
        return res.json({success:false, message:error.message});
    }
}

//send password reset otp
export const sendPasswordResetOtp = async(req,res)=>{
    const {email} = req.body;

    if(!email){
        return res.json({success:false, message:"Email is required"});
    }

    try{

        const user = await userModel.findOne({email});
        if(!user){
            return res.json({success:false, message:"User not found"});
        }

         const otp = String(Math.floor(100000+ Math.random()*90000));

      user.resetOtp = otp;
        user.resetOtpExpireAt = Date.now() + 10*60*1000; // 10 minutes

        await user.save();

        const mailOptions = {
            from: process.env.SENDER_EMAIL,
            to: user.email,
            subject: 'Password Reset OTP',
            text: `your password reset OTP is: ${otp}\n\nPlease enter this code to reset your password.`
        }

        await transporter.sendMail(mailOptions);

        return res.json({success:true, message:"Password reset OTP sent successfully"});


    } catch(error){
        return res.json({success:false, message:error.message});
    }
}

//reset password using otp
export const resetPassword = async(req,res)=>{
    const {email, otp, newPassword} = req.body;

    if(!email || !otp || !newPassword){
        return res.json({success:false, message:"All fields are required"});
    }
    try{

        const user = await userModel.findOne({email});

        if(!user){
            return res.json({success:false, message:"User not found"});
        }
        if(user.resetOtp === '' || user.resetOtp != otp){
            return res.json({success:false, message:"Invalid OTP"});
        }
        if(user.resetOtpExpireAt < Date.now()){
            return res.json({success:false, message:"OTP has expired"});
        }

        user.password = await bcrypt.hash(newPassword,10);
        user.resetOtp = '';
        user.resetOtpExpireAt = 0;

        await user.save();

        return res.json({success:true, message:"Password reset successfully"});

    } catch(error){
        return res.json({success:false, message:error.message});
    }
}