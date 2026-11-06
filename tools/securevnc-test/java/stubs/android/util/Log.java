package android.util;
public final class Log {
  static boolean on = System.getenv("SVNC_DEBUG") != null;
  private static int p(String l, String t, String m){ if(on) System.err.println(l+"/"+t+": "+m); return 0; }
  public static int d(String t,String m){return p("D",t,m);} public static int i(String t,String m){return p("I",t,m);}
  public static int w(String t,String m){return p("W",t,m);} public static int e(String t,String m){return p("E",t,m);}
  public static int v(String t,String m){return p("V",t,m);} public static int e(String t,String m,Throwable x){return p("E",t,m+" "+x);}
  public static int w(String t,String m,Throwable x){return p("W",t,m+" "+x);}
  public static String getStackTraceString(Throwable t){ return String.valueOf(t); }
}
