from django.urls import path, include

urlpatterns = [
    path('api/auth/', include('core_app.urls.auth')),
]