import { LoginForm } from "./login-form";
import { isMockLogin } from "@/lib/boot";

export const dynamic = "force-dynamic";

export default function LoginPage() {
  return (
    <>
      <h1>Sign in</h1>
      {isMockLogin() && <p className="banner">Mock login (development only). Any password works, and the code is 000000.</p>}
      <LoginForm />
    </>
  );
}
