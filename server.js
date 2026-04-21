const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json());

const SECRET = "secret123";

// DB
mongoose.connect("mongodb://127.0.0.1:27017/portfolio")
.then(()=>console.log("MongoDB Connected"))
.catch(err=>console.log(err));

// MODELS
const User = mongoose.model("User",{name:String,email:String,password:String});
const Profile = mongoose.model("Profile",{email:String,name:String,age:String,city:String});
const Project = mongoose.model("Project",{email:String,title:String,desc:String});
const Contact = mongoose.model("Contact",{name:String,email:String,message:String});

// REGISTER
app.post("/register", async(req,res)=>{
  const hash = await bcrypt.hash(req.body.password,10);
  await User.create({name:req.body.name,email:req.body.email,password:hash});
  res.json({message:"Registered"});
});

// LOGIN
app.post("/login", async(req,res)=>{
  const user = await User.findOne({email:req.body.email});
  if(!user) return res.json({success:false,message:"User not found"});

  const ok = await bcrypt.compare(req.body.password,user.password);
  if(!ok) return res.json({success:false,message:"Wrong password"});

  const token = jwt.sign({email:user.email},SECRET);
  res.json({success:true,token});
});

// AUTH
function auth(req,res,next){
  const token = req.headers.authorization;
  if(!token) return res.json({message:"No token"});
  const data = jwt.verify(token,SECRET);
  req.user = data;
  next();
}

// PROFILE
app.post("/profile",auth,async(req,res)=>{
  await Profile.findOneAndUpdate(
    {email:req.user.email},
    req.body,
    {upsert:true}
  );
  res.json({message:"Saved"});
});

app.get("/profile",auth,async(req,res)=>{
  const data = await Profile.findOne({email:req.user.email});
  res.json(data||{});
});

// PROJECT
app.post("/project",auth,async(req,res)=>{
  await Project.create({...req.body,email:req.user.email});
  res.json({message:"Added"});
});

app.get("/projects",auth,async(req,res)=>{
  const data = await Project.find({email:req.user.email});
  res.json(data);
});

app.delete("/project/:id",async(req,res)=>{
  await Project.findByIdAndDelete(req.params.id);
  res.json({message:"Deleted"});
});

// CONTACT
app.post("/contact", async(req,res)=>{
  await Contact.create(req.body);
  res.json({message:"Sent"});
});

// RESET PASSWORD
app.post("/reset-password", async(req,res)=>{
  const user = await User.findOne({email:req.body.email});
  if(!user) return res.json({message:"User not found"});

  const hash = await bcrypt.hash(req.body.newPassword,10);
  user.password = hash;
  await user.save();

  res.json({message:"Updated"});
});

app.listen(5000,()=>console.log("Server running on 5000"));