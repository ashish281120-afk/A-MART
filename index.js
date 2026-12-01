import "dotenv/config";
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";

const app=express();
app.use(cors({origin:process.env.CLIENT_URL||"http://localhost:5173"}));
app.use(express.json({limit:"1mb"}));
const PORT=process.env.PORT||4000;
const JWT_SECRET=process.env.JWT_SECRET||"dev-only-change-this-secret";
const users=[]; const orders=[]; const catalog=[];
const sign=user=>jwt.sign({id:user.id,role:user.role},JWT_SECRET,{expiresIn:"2h"});
function auth(req,res,next){const token=(req.headers.authorization||"").replace("Bearer ","");try{req.user=jwt.verify(token,JWT_SECRET);next()}catch{return res.status(401).json({error:"Authentication required"})}}
function admin(req,res,next){if(req.user?.role!=="admin")return res.status(403).json({error:"Admin access required"});next()}
app.get("/api/health",(_,res)=>res.json({ok:true,service:"A MART API"}));
app.post("/api/auth/register",async(req,res)=>{const {name,email,password}=req.body||{};if(!name||!email||!password||password.length<8)return res.status(400).json({error:"Name, email and an 8-character password are required"});if(users.some(u=>u.email===email.toLowerCase()))return res.status(409).json({error:"Account already exists"});const user={id:crypto.randomUUID(),name,email:email.toLowerCase(),password:await bcrypt.hash(password,12),role:"customer"};users.push(user);res.status(201).json({token:sign(user),user:{id:user.id,name:user.name,email:user.email}})});
app.post("/api/auth/login",async(req,res)=>{const {email,password}=req.body||{};const user=users.find(u=>u.email===String(email||"").toLowerCase());if(!user||!await bcrypt.compare(password||"",user.password))return res.status(401).json({error:"Invalid email or password"});res.json({token:sign(user),user:{id:user.id,name:user.name,email:user.email,role:user.role}})});
app.get("/api/products",(_,res)=>res.json(catalog));
app.post("/api/products",auth,admin,(req,res)=>{const {name,price,category}=req.body||{};if(!name||!Number.isFinite(Number(price))||Number(price)<=0)return res.status(400).json({error:"Valid name and price required"});const p={id:crypto.randomUUID(),name,price:Number(price),category:category||"Other",createdAt:new Date().toISOString()};catalog.push(p);res.status(201).json(p)});
app.delete("/api/products/:id",auth,admin,(req,res)=>{const i=catalog.findIndex(p=>p.id===req.params.id);if(i<0)return res.sendStatus(404);catalog.splice(i,1);res.sendStatus(204)});
app.post("/api/orders",auth,(req,res)=>{const {items,address,paymentMethod}=req.body||{};if(!Array.isArray(items)||!items.length||!address)return res.status(400).json({error:"Items and delivery address are required"});const order={id:"AM-"+crypto.randomBytes(4).toString("hex").toUpperCase(),userId:req.user.id,items,address,paymentMethod:paymentMethod||"COD",status:"PLACED",createdAt:new Date().toISOString()};orders.push(order);res.status(201).json(order)});
app.get("/api/orders",auth,(req,res)=>res.json(orders.filter(o=>o.userId===req.user.id)));
app.get("/api/admin/orders",auth,admin,(_,res)=>res.json(orders));
app.patch("/api/admin/orders/:id",auth,admin,(req,res)=>{const o=orders.find(x=>x.id===req.params.id);if(!o)return res.sendStatus(404);const allowed=["PROCESSING","SHIPPED","OUT_FOR_DELIVERY","DELIVERED","CANCELLED"];if(!allowed.includes(req.body.status))return res.status(400).json({error:"Invalid order status"});o.status=req.body.status;res.json(o)});
app.post("/api/payments/razorpay/order",auth,async(req,res)=>{if(!process.env.RAZORPAY_KEY_ID||!process.env.RAZORPAY_KEY_SECRET)return res.status(503).json({error:"Payment gateway is not configured"});return res.status(501).json({error:"Connect the Razorpay SDK and webhook verification before enabling live payments"})});
app.get("/api/admin/summary",auth,admin,(_,res)=>res.json({products:catalog.length,orders:orders.length,revenue:orders.reduce((s,o)=>s+(Number(o.total)||0),0),customers:users.filter(u=>u.role==="customer").length}));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Unexpected server error"})});
app.listen(PORT,()=>console.log(`A MART API listening on http://localhost:${PORT}`));
