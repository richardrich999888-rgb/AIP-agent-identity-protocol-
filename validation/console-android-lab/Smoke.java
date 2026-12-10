package lab.vanian.smoke;
import android.app.Activity;
import android.os.Bundle;
import android.os.SystemClock;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.view.MotionEvent;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.content.pm.PackageInfo;
import org.json.JSONObject;
import java.io.FileOutputStream;
import java.util.concurrent.atomic.AtomicInteger;

public final class Smoke extends Activity {
    private WebView view;
    private final JSONObject report = new JSONObject();
    private final AtomicInteger liveRequests = new AtomicInteger();
    private long started;
    private int stage, beforeRetry;
    private boolean done;
    private static final String BASE="http://127.0.0.1:8799/home?mode=";
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        view = new WebView(this); setContentView(view);
        view.getSettings().setJavaScriptEnabled(true); view.getSettings().setDomStorageEnabled(true);
        view.getSettings().setUseWideViewPort(true); view.getSettings().setLoadWithOverviewMode(true);
        view.getSettings().setCacheMode(android.webkit.WebSettings.LOAD_NO_CACHE);
        view.setWebViewClient(new WebViewClient(){
            @Override public WebResourceResponse shouldInterceptRequest(WebView w, WebResourceRequest request){
                android.net.Uri uri=request.getUrl();
                if(uri.getPath()!=null && uri.getPath().startsWith("/api/") && "live".equals(uri.getQueryParameter("mode"))) liveRequests.incrementAndGet();
                return super.shouldInterceptRequest(w, request);
            }
        });
        try {
            PackageInfo p=WebView.getCurrentWebViewPackage(); report.put("webviewPackage",p.packageName);report.put("webviewVersion",p.versionName);
            report.put("androidRelease",android.os.Build.VERSION.RELEASE);report.put("androidApi",android.os.Build.VERSION.SDK_INT);
            report.put("model",android.os.Build.MODEL);report.put("userAgent",view.getSettings().getUserAgentString());
            report.put("hardware",android.os.Build.HARDWARE);
        } catch(Exception e){finishRun(false,e.toString());return;}
        started=SystemClock.elapsedRealtime();view.loadUrl(BASE+"demo");view.postDelayed(this::poll,400);
    }
    private void screenshot(String name)throws Exception{
        Bitmap b=Bitmap.createBitmap(view.getWidth(),view.getHeight(),Bitmap.Config.ARGB_8888);
        view.draw(new Canvas(b));try(FileOutputStream f=openFileOutput(name,MODE_PRIVATE)){b.compress(Bitmap.CompressFormat.PNG,100,f);}b.recycle();
    }
    private void tap(String label){
        String code="(()=>{let e=Array.from(document.querySelectorAll('button')).find(e=>e.innerText.trim()==="+JSONObject.quote(label)+");if(!e)return null;e.scrollIntoView({block:'center'});let b=e.getBoundingClientRect();return {x:b.left+b.width/2,y:b.top+b.height/2,w:innerWidth}})()";
        view.evaluateJavascript(code,raw->{try{JSONObject loc=new JSONObject(raw);float sc=view.getWidth()/(float)loc.getDouble("w");float x=(float)loc.getDouble("x")*sc,y=(float)loc.getDouble("y")*sc;
            long at=SystemClock.uptimeMillis();MotionEvent down=MotionEvent.obtain(at,at,MotionEvent.ACTION_DOWN,x,y,0);view.dispatchTouchEvent(down);down.recycle();
            view.postDelayed(()->{MotionEvent up=MotionEvent.obtain(at,SystemClock.uptimeMillis(),MotionEvent.ACTION_UP,x,y,0);view.dispatchTouchEvent(up);up.recycle();},65);
        }catch(Exception e){finishRun(false,e.toString());}});
    }
    private void poll(){
        if(done)return;
        String state="(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth,kpis:document.querySelectorAll('.kpi').length,healthy:document.body?.innerText.includes('AI activity over time'),offline:document.body?.innerText.includes('Live telemetry unavailable'),url:location.href}))()";
        view.evaluateJavascript(state,raw->{try{
            JSONObject s=new JSONObject(raw);report.put("lastDOM",s);report.put("stage",stage);
            boolean width=s.getInt("width")>0 && s.getInt("width")<=450 && s.getInt("scroll")<=s.getInt("width");
            boolean healthy=s.optBoolean("healthy") && s.getInt("kpis")==4;
            boolean refused=s.optBoolean("offline") && s.getInt("kpis")==0 && s.getString("url").contains("mode=live");
            if(stage==0 && healthy && width){report.put("demoHealthyAndNarrow",s);screenshot("demo.png");stage++;started=SystemClock.elapsedRealtime();view.loadUrl(BASE+"live");}
            else if(stage==1 && refused && width && liveRequests.get()>0){report.put("liveUnavailableAndNoDemoRows",s);screenshot("unavailable.png");beforeRetry=liveRequests.get();stage++;started=SystemClock.elapsedRealtime();tap("Retry");}
            else if(stage==2 && refused && liveRequests.get()>beforeRetry){report.put("retryIssuedAnotherLiveRequest",true);report.put("liveRequestsBeforeRetry",beforeRetry);stage++;started=SystemClock.elapsedRealtime();tap("Open demo workspace");}
            else if(stage==3 && healthy && width && !s.getString("url").contains("mode=live")){report.put("explicitDemoRecovery",s);screenshot("recovered.png");finishRun(true,"completed");return;}
            if(SystemClock.elapsedRealtime()-started>45000){finishRun(false,"Timed out waiting for stage "+stage);return;}
            view.postDelayed(this::poll,350);
        }catch(Exception e){if(SystemClock.elapsedRealtime()-started>45000)finishRun(false,e.toString());else view.postDelayed(this::poll,350);}});
    }
    private void finishRun(boolean ok,String detail){
        if(done)return;done=true;
        try{report.put("pass",ok);report.put("detail",detail);report.put("liveRequestCount",liveRequests.get());report.put("stage",stage);
            try(FileOutputStream out=openFileOutput("report.json",MODE_PRIVATE)){out.write(report.toString(2).getBytes("UTF-8"));}
        }catch(Exception e){android.util.Log.e("Smoke","test report write",e);}
    }
}
