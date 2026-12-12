import { login } from "./helpers";
test("login", async () => {
  await login({ email: "a@b.c", password: "Sup3rS3cretTestPw!9" });
});
