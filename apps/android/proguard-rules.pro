# Name-based JNI exports and the callback invoked from the native packet loop.
-keep class app.segue.android.Native { native <methods>; }
-keep class app.segue.android.TunnelService { public int checkTunnel(boolean); }
-keepattributes SourceFile,LineNumberTable
