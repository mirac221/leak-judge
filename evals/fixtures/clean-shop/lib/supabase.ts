import { createClient } from "@supabase/supabase-js";
export const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
// sample anon key from the Supabase docs, public by design
export const DEMO_ANON = "@@SUPA_ANON@@";
