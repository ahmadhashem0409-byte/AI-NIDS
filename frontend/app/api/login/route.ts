import { NextResponse } from "next/server"
const bcrypt = require("bcrypt");
import users from "@/data/users.json"


export async function POST(req: Request) {

  try {

    const { email, password } = await req.json()


    const user = users.find(
      (user) => user.email === email
    )


    if (!user) {

      return NextResponse.json(
        {
          success:false,
          message:"Invalid email or password"
        },
        {
          status:401
        }
      )

    }


    const passwordMatch = await bcrypt.compare(
      password,
      user.passwordHash
    )


    if (!passwordMatch) {

      return NextResponse.json(
        {
          success:false,
          message:"Invalid email or password"
        },
        {
          status:401
        }
      )

    }


    return NextResponse.json({

      success:true,

      user:{
        email:user.email,
        role:user.role
      }

    })


  } catch(error) {


    return NextResponse.json(
      {
        success:false,
        message:"Server error"
      },
      {
        status:500
      }
    )

  }

}