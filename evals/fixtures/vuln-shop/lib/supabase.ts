import { createClient } from "@supabase/supabase-js";
export const admin = createClient("https://abc.supabase.co", "@@SUPA_SERVICE@@");
